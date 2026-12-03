package diagnostics

import (
	"bytes"
	"context"
	"crypto/x509"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"shixpeer.com/ward/internal/agent/scan"
	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
)

type locatedFile struct{ root, path string }

// Glob traversal stays inside an OS root. No unbounded Walk or '**' expansion.
func scopedGlob(root, pattern string) ([]locatedFile, bool) {
	dir, e := os.OpenRoot(root)
	if e != nil {
		return nil, true
	}
	defer dir.Close()
	paths := []string{"."}
	budget := 0
	for _, part := range strings.Split(pattern, "/") {
		next := []string{}
		for _, prefix := range paths {
			if !strings.Contains(part, "*") {
				next = append(next, filepath.Join(prefix, part))
				continue
			}
			f, e := dir.Open(prefix)
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				return nil, true
			}
			entries, e := f.ReadDir(257)
			f.Close()
			if e != nil && e != io.EOF || len(entries) > 256 {
				return nil, true
			}
			for _, entry := range entries {
				budget++
				if budget > 2048 {
					return nil, true
				}
				ok, _ := filepath.Match(part, entry.Name())
				if ok {
					next = append(next, filepath.Join(prefix, entry.Name()))
				}
			}
		}
		if len(next) > 128 {
			return nil, true
		}
		paths = next
	}
	out := []locatedFile{}
	for _, p := range paths {
		st, e := dir.Stat(p)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil || !st.Mode().IsRegular() {
			return out, true
		}
		out = append(out, locatedFile{root, p})
	}
	return out, false
}
func locations(s inventory.Snapshot, c model.Check, roots ObservationRoots) ([]locatedFile, bool) {
	out := []locatedFile{}
	unknown := false
	seen := map[string]bool{}
	applicationBudget := 64
	for _, l := range c.Locations {
		bases := []string{}
		paths := []string{l.Path}
		switch l.Root {
		case "home":
			bases = []string{roots.Home}
		case "system":
			bases = []string{"/"}
		case "workspace":
			bases = []string{roots.Workspace}
		default:
			ns, id, _ := strings.Cut(l.Root, ":")
			for _, a := range s.Applications {
				match := ns == "application" && a.Identifier == id || (ns == "application_prefix" || ns == "application_profile") && strings.HasPrefix(a.Identifier, id)
				if !match {
					continue
				}
				applicationBudget--
				if applicationBudget < 0 {
					return nil, true
				}
				if !filepath.IsAbs(a.BundlePath) || len(a.BundlePath) > 2048 {
					unknown = true
					continue
				}
				if ns == "application_profile" {
					raw, status := readObservationBounded(a.BundlePath, "Contents/Resources/product-info.json", 2<<20)
					if status != "read" {
						unknown = true
						continue
					}
					directory, err := jsonMetadata(raw, []string{"dataDirectoryName"})
					if err != nil || !regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`).MatchString(directory) {
						unknown = true
						continue
					}
					files, bad := scopedGlob(roots.Home, strings.ReplaceAll(l.Path, "{dataDirectoryName}", directory))
					out = append(out, files...)
					if len(out) > 128 {
						return nil, true
					}
					unknown = unknown || bad
				} else {
					bases = append(bases, a.BundlePath)
				}
			}
		}
		for _, base := range bases {
			if base == "" {
				unknown = true
				continue
			}
			for _, p := range paths {
				files, bad := scopedGlob(base, p)
				unknown = unknown || bad
				for _, f := range files {
					k := f.root + "\x00" + f.path
					if !seen[k] {
						out = append(out, f)
						if len(out) > 128 {
							return nil, true
						}
						seen[k] = true
					}
				}
			}
		}
	}
	if len(out) > 128 {
		return nil, true
	}
	return out, unknown
}

var javaBuild = regexp.MustCompile(`^([0-9.]+)(?:\+[0-9]+-)?b([0-9]+)\.([0-9]+)$`)

func assessJavaBuild(value string, fixed []string) string {
	got := javaBuild.FindStringSubmatch(value)
	if got == nil {
		return "unknown"
	}
	for _, v := range fixed {
		f := javaBuild.FindStringSubmatch(v)
		if f == nil || (got[1] != f[1] || got[2] != f[2]) {
			continue
		}
		a, e := strconv.ParseUint(got[3], 10, 32)
		b, ee := strconv.ParseUint(f[3], 10, 32)
		if e != nil || ee != nil {
			return "unknown"
		}
		if a < b {
			return "present"
		}
		return "absent"
	}
	return "unknown"
}
func properties(raw []byte) (map[string]string, error) {
	m := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if _, exists := m[key]; exists {
			return nil, errors.New("duplicate property")
		}
		m[key] = strings.Trim(strings.TrimSpace(value), `"`)
	}
	return m, nil
}
func jsonMetadata(raw []byte, keys []string) (string, error) {
	if len(raw) > 8 && string(raw[:8]) == "bplist00" || bytes.Contains(raw, []byte("<plist")) {
		if runtime.GOOS != "darwin" {
			return "", errors.New("unsupported plist")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", "--", "-")
		cmd.Stdin = bytes.NewReader(raw)
		var out boundedOutput
		cmd.Stdout = &out
		cmd.Stderr = io.Discard
		if cmd.Run() != nil || out.exceeded {
			return "", errors.New("plist unavailable")
		}
		raw = out.Bytes()
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		trimmed := bytes.TrimSpace(raw)
		if bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("[")) {
			return "", errors.New("malformed JSON metadata")
		}
		m, e := properties(raw)
		if e != nil || len(keys) != 1 {
			return "", errors.New("invalid metadata")
		}
		v, ok := m[keys[0]]
		if !ok {
			return "", errors.New("missing property")
		}
		return v, nil
	}
	// The duplicate-key rejecting parser also bounds JSON nesting/arrays.
	d := json.NewDecoder(bytes.NewReader(raw))
	value, e := metadataValue(d, 0)
	if e != nil {
		return "", e
	}
	if _, e = d.Token(); e != io.EOF {
		return "", errors.New("trailing metadata")
	}
	for _, key := range keys {
		m, ok := value.(map[string]any)
		if !ok {
			return "", errors.New("invalid key path")
		}
		value = m[key]
	}
	v, ok := value.(string)
	if !ok || len(v) > 128 {
		return "", errors.New("unsupported metadata version")
	}
	return v, nil
}

// JKS trusted certificate entries only; encrypted private keys are never decoded.
func jksSubjects(raw []byte) ([]string, error) {
	r := bytes.NewReader(raw)
	u32 := func() (uint32, error) { var v uint32; e := binary.Read(r, binary.BigEndian, &v); return v, e }
	utf := func() (string, error) {
		var n uint16
		if e := binary.Read(r, binary.BigEndian, &n); e != nil {
			return "", e
		}
		b := make([]byte, n)
		_, e := io.ReadFull(r, b)
		return string(b), e
	}
	magic, e := u32()
	if e != nil || magic != 0xfeedfeed {
		return nil, errors.New("unsupported trust store")
	}
	version, e := u32()
	if e != nil || (version != 1 && version != 2) {
		return nil, errors.New("unsupported JKS version")
	}
	n, e := u32()
	if e != nil || n > 4096 {
		return nil, errors.New("trust store limit")
	}
	names := []string{}
	for range n {
		tag, e := u32()
		if e != nil || tag != 2 {
			return nil, errors.New("unsupported JKS entry")
		}
		if _, e = utf(); e != nil {
			return nil, e
		}
		if _, e = r.Seek(8, io.SeekCurrent); e != nil {
			return nil, e
		}
		if version == 2 {
			kind, e := utf()
			if e != nil || kind != "X.509" {
				return nil, errors.New("unsupported certificate")
			}
		}
		size, e := u32()
		if e != nil || size > 1<<20 || int(size) > r.Len() {
			return nil, errors.New("certificate limit")
		}
		b := make([]byte, size)
		io.ReadFull(r, b)
		cert, e := x509.ParseCertificate(b)
		if e != nil {
			return nil, e
		}
		names = append(names, cert.Subject.CommonName)
	}
	if r.Len() != 20 {
		return nil, errors.New("invalid JKS footer")
	}
	return names, nil
}

type boundedOutput struct {
	bytes.Buffer
	exceeded bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > observationLimit {
		b.exceeded = true
		return 0, errors.New("output limit")
	}
	return b.Buffer.Write(p)
}
func isolatedVersion(ctx context.Context, f locatedFile, c model.Check) (string, error) {

	// Resolve local executable symlinks before pinning the exec capability. No shell,
	// host writes, child forks, networking or Mach IPC is allowed by this profile.
	path, e := filepath.EvalSymlinks(filepath.Join(f.root, f.path))
	if e != nil {
		return "", e
	}
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 || st.Size() > 256<<20 {
		return "", errors.New("not an executable")
	}
	if c.Module != "" {
		if info, e := buildinfo.ReadFile(path); e == nil && info.Main.Path == c.Module {
			v := strings.TrimPrefix(info.Main.Version, "v")
			if numericRelease.MatchString(v) {
				return v, nil
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd, cleanup, e := isolatedCommand(ctx, path, c.Arguments)
	if e != nil {
		return "", e
	}
	defer cleanup()
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=/var/empty", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C"}
	cmd.Stdin = nil
	var out boundedOutput
	cmd.Stdout = &out
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil || out.exceeded {
		return "", errors.New("isolated version probe unavailable")
	}
	m := regexp.MustCompile(c.Pattern).FindStringSubmatch(out.String())
	if len(m) != 2 || len(m[1]) > 80 {
		return "", errors.New("version not identified")
	}
	if c.ReleasePattern != "" && !regexp.MustCompile(c.ReleasePattern).MatchString(out.String()) {
		return m[1], errors.New("distributor build requires vendor-specific patch evidence")
	}
	return m[1], nil
}
func crlHeader(f locatedFile) (map[string]any, error) {
	root, e := os.OpenRoot(f.root)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	file, e := root.OpenFile(f.path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
		return nil, errors.New("CRLSet limit")
	}
	var n uint16
	if e = binary.Read(file, binary.LittleEndian, &n); e != nil || int64(n)+2 > st.Size() {
		return nil, errors.New("invalid CRLSet")
	}
	raw := make([]byte, n)
	if _, e = io.ReadFull(file, raw); e != nil {
		return nil, e
	}
	v, e := metadataValue(json.NewDecoder(bytes.NewReader(raw)), 0)
	m, ok := v.(map[string]any)
	if e != nil || !ok || m["ContentType"] != "CRLSet" || m["Version"] != float64(0) || m["DeltaFrom"] != float64(0) {
		return nil, errors.New("unsupported CRLSet")
	}
	return m, nil
}
func observeMetadata(ctx context.Context, s inventory.Snapshot, c model.Check, roots ObservationRoots) model.Evidence {
	out := model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "The reviewed component metadata could not be established."}
	files, bad := locations(s, c, roots)
	if c.Kind == "credential_destinations" || c.Kind == "credential_approvals" {
		return observeCredentials(ctx, s, c, roots, files, bad)
	}
	if len(files) == 0 {
		if (c.Kind == "isolated_cli_version" || c.Kind == "runtime_overrides") && !bad {
			out.Status = "absent"
			if c.Kind == "runtime_overrides" {
				out.Detail = "No option file was observed at the reviewed locations; process environment overrides are outside this check."
			} else {
				out.Detail = "No CLI candidate was observed at the reviewed locations. Other paths and accounts are outside this check."
			}
		}
		return out
	}
	out.Status = "absent"
	if bad {
		out.Status = "unknown"
	}
	details := []string{}
	merge := func(status string) {
		if status == "present" {
			out.Status = "present"
		} else if status == "unknown" && out.Status != "present" {
			out.Status = "unknown"
		}
	}
	if c.Kind == "chromium_crlset" {
		// Old cached component revisions are not the active version. Select the greatest
		// sequence separately for each installed profile, then check freshness and keys.
		latest := map[string]map[string]any{}
		for _, f := range files {
			h, e := crlHeader(f)
			if e != nil {
				merge("unknown")
				continue
			}
			seq, ok := h["Sequence"].(float64)
			if !ok {
				merge("unknown")
				continue
			}
			group := f.root + "/" + filepath.Dir(filepath.Dir(f.path))
			prev := latest[group]
			if prev == nil || seq > prev["Sequence"].(float64) {
				latest[group] = h
			}
		}
		for _, h := range latest {
			expiry, ok := h["NotAfter"].(float64)
			if !ok || expiry <= float64(time.Now().Unix()) {
				merge("unknown")
				continue
			}
			a, ok := h["BlockedSPKIs"].([]any)
			if !ok {
				merge("unknown")
				continue
			}
			blocked := map[string]bool{}
			for _, v := range a {
				if text, ok := v.(string); ok {
					blocked[text] = true
				}
			}
			missing := 0
			for _, v := range c.Values {
				b, e := base64.StdEncoding.DecodeString(v)
				if e != nil || len(b) != 32 || !blocked[v] {
					missing++
				}
			}
			if missing > 0 {
				merge("present")
			} else {
				details = append(details, "Current local certificate-revocation metadata contains every reviewed TLS key block.")
			}
		}
		if len(latest) == 0 {
			out.Status = "unknown"
		}
		out.Detail = "Inspected the newest full CRLSet for each observed installed profile. Missing/expired metadata cannot establish protection."
		if out.Status == "absent" {
			out.Detail = strings.Join(details, " ") + " This is a local metadata observation, not runtime attestation."
		}
		return out
	}
	for _, f := range files {
		if ctx.Err() != nil {
			merge("unknown")
			break
		}
		if c.Kind == "isolated_cli_version" {
			patched := false
			resolved, _ := filepath.EvalSymlinks(filepath.Join(f.root, f.path))
			if roots.policy != nil {
				for _, pkg := range s.Packages {
					if pkg.Manager != "homebrew-formula" || pkg.Provenance != "homebrew/core" {
						continue
					}
					suffix := "/" + pkg.Name + "/" + pkg.Version + "/bin/" + filepath.Base(resolved)
					if !strings.HasSuffix(resolved, suffix) {
						continue
					}
					for _, id := range roots.advisoryIDs {
						patched = patched || scan.ProductVersionExcluded(roots.policy, roots.policy.Formula[pkg.Name], id, pkg.Manager, pkg.Name, pkg.Version, pkg.UpstreamVersion, s.Host.OS, pkg.HomebrewBottle)
					}
				}
			}
			if patched {
				details = append(details, "Signed CVE-specific backport evidence covers this exact installed CLI.")
				continue
			}
			v, e := isolatedVersion(ctx, f, c)
			if numericRelease.MatchString(v) && len(v) <= 128 {
				out.Observed = v
			}
			if e != nil {
				merge("unknown")
				if numericRelease.MatchString(v) {
					details = append(details, "Observed release: "+v+"; distributor build applicability needs vendor evidence.")
				}
				continue
			}
			merge(affectedVersion(v, c.Ranges))
			details = append(details, "Observed isolated CLI release: "+v)
			continue
		}
		raw, status := readObservation(f.root, f.path)
		if c.Kind == "jks_subjects" {
			raw, status = readObservationBounded(f.root, f.path, 2<<20)
		}
		if status != "read" {
			merge("unknown")
			continue
		}
		switch c.Kind {
		case "runtime_overrides":
			out.Detail = "Inspected the reviewed option files. No named runtime/trust-store override was observed; process environment and other option locations are outside this check."
			for _, line := range strings.Split(string(raw), "\n") {
				line = strings.TrimSpace(line)
				for _, key := range c.Keys {
					if strings.HasPrefix(line, "-D"+key+"=") {
						merge("unknown")
						details = append(details, "Runtime or trust-store override observed; bundled defaults do not establish the effective runtime configuration.")
					}
				}
			}
		case "java_runtime_build":
			m, e := properties(raw)
			if e != nil {
				merge("unknown")
				continue
			}
			v := m["JAVA_RUNTIME_VERSION"]
			merge(assessJavaBuild(v, c.FixedBuilds))
			if javaBuild.MatchString(v) && len(v) <= 128 {
				out.Observed = v
				details = append(details, "Observed runtime build: "+v)
			}
		case "metadata_version":
			v, e := jsonMetadata(raw, c.Keys)
			if e != nil {
				merge("unknown")
				if numericRelease.MatchString(v) {
					details = append(details, "Observed release: "+v+"; distributor build applicability needs vendor evidence.")
				}
				continue
			}
			merge(affectedVersion(v, c.Ranges))
			if numericRelease.MatchString(v) && len(v) <= 128 {
				out.Observed = v
				details = append(details, "Observed component release: "+v)
			}
		case "jks_subjects":
			names, e := publicTrustSubjects(raw)
			if e != nil {
				merge("unknown")
				continue
			}
			for _, name := range c.Values {
				if slices.Contains(names, name) {
					merge("present")
				}
			}
			details = append(details, "Compared public certificates in the inspected JKS/PKCS12 store; private keys and passwords were not retained.")
		}
	}
	if len(details) > 3 {
		details = details[:3]
	}
	if len(details) > 0 {
		out.Detail = strings.Join(details, " ")
		if len(out.Detail) > 500 {
			out.Detail = out.Detail[:500]
		}
	}
	return out
}
