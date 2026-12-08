package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	inspector "shixpeer.com/ward/internal/agent/projectscan"
	"shixpeer.com/ward/internal/agent/scan"
	warningmatcher "shixpeer.com/ward/internal/agent/warninglists" // Published malware fingerprints only; never authentication/integrity.
	"shixpeer.com/ward/internal/snapshot"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
)

// ObservationRoots are local capabilities, never paths selected by remote news.
// A workspace must be explicitly selected by the user; no home/project traversal.
type ObservationRoots struct {
	Home, Workspace string
	policy          *snapshot.ProductPolicy
	advisoryIDs     []string
	warningLookup   warningmatcher.Lookup
}

const observationLimit = 256 << 10

func readObservation(root, relative string) ([]byte, string) {
	return readObservationBounded(root, relative, observationLimit)
}
func readObservationBounded(root, relative string, limit int) ([]byte, string) {
	if root == "" {
		return nil, "unknown"
	}
	dir, e := os.OpenRoot(root)
	if e != nil {
		return nil, "unknown"
	}
	defer dir.Close()
	f, e := dir.OpenFile(relative, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if errors.Is(e, os.ErrNotExist) {
		return nil, "absent"
	}
	if e != nil {
		return nil, "unknown"
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > int64(limit) {
		return nil, "unknown"
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || len(b) > limit {
		return nil, "unknown"
	}
	return b, "read"
}

var numericRelease = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+){0,7})(?:(alpha|beta|rc)([0-9]+))?$`)

func compareRelease(a, b string) (int, bool) {
	parse := func(s string) ([]uint64, bool) {
		m := numericRelease.FindStringSubmatch(s)
		if m == nil {
			return nil, false
		}
		out := make([]uint64, 10)
		for i, p := range strings.Split(m[1], ".") {
			n, e := strconv.ParseUint(p, 10, 32)
			if e != nil {
				return nil, false
			}
			out[i] = n
		}
		out[8] = 4
		if m[2] != "" {
			out[8] = uint64(slices.Index([]string{"alpha", "beta", "rc"}, m[2]) + 1)
			n, e := strconv.ParseUint(m[3], 10, 32)
			if e != nil {
				return nil, false
			}
			out[9] = n
		}
		return out, true
	}
	x, ok := parse(a)
	if !ok {
		return 0, false
	}
	y, ok := parse(b)
	if !ok {
		return 0, false
	}
	return slices.Compare(x, y), true
}
func affectedVersion(version string, ranges []model.VersionRange) string {
	unknown := false
	for _, r := range ranges {
		lo, a := compareRelease(version, r.Introduced)
		hi, b := compareRelease(version, r.Fixed)
		order, valid := compareRelease(r.Introduced, r.Fixed)
		if !a || !b || !valid || order >= 0 {
			unknown = true
			continue
		}
		if lo >= 0 && hi < 0 {
			return "present"
		}
	}
	if unknown {
		return "unknown"
	}
	return "absent"
}
func observeVersion(s inventory.Snapshot, c model.Check, roots ObservationRoots) model.Evidence {
	out := model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "The software was not observed within this inventory. Private copies and other accounts are not covered."}
	versions := []string{}
	excluded := false
	if c.Kind == "installed_version" {
		ns, id, _ := strings.Cut(c.Equals, ":")
		if ns == "application" {
			for _, a := range s.Applications {
				if a.Identifier == id {
					if a.VersionKind == "release" {
						versions = append(versions, a.Version)
					} else {
						versions = append(versions, "")
					}
				}
			}
		}
		if ns == "package" {
			for _, p := range s.Packages {
				if p.Name == id {
					if p.Manager == "homebrew-formula" && p.Provenance == "homebrew/core" {
						patched := false
						if roots.policy != nil {
							for _, id := range roots.advisoryIDs {
								patched = patched || scan.ProductVersionExcluded(roots.policy, roots.policy.Formula[p.Name], id, p.Manager, p.Name, p.Version, p.UpstreamVersion, s.Host.OS, p.HomebrewBottle)
							}
						}
						if patched {
							excluded = true
							continue
						}
						versions = append(versions, p.UpstreamVersion)
					} else {
						versions = append(versions, "")
					}
				}
			}
		}
	} else {
		dir, e := os.OpenRoot(roots.Home)
		if e != nil {
			return out
		}
		defer dir.Close()
		ext, e := dir.Open(c.Path)
		if errors.Is(e, os.ErrNotExist) {
			out.Status = "absent"
			out.Detail = "No extension directory at the reviewed location. Removed extensions and past exposure are not covered."
			return out
		}
		if e != nil {
			return out
		}
		defer ext.Close()
		entries, e := ext.ReadDir(1025)
		if e != nil && e != io.EOF || len(entries) > 1024 {
			return out
		}
		unknown := false
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			raw, status := readObservation(roots.Home, filepath.Join(c.Path, entry.Name(), "package.json"))
			if status != "read" {
				unknown = true
				continue
			}
			// Reuse the bounded JSON parser, rejecting duplicate keys and deep objects.
			d := json.NewDecoder(strings.NewReader(string(raw)))
			v, e := metadataValue(d, 0)
			if e != nil {
				unknown = true
				continue
			}
			if _, e = d.Token(); e != io.EOF {
				unknown = true
				continue
			}
			object, ok := v.(map[string]any)
			if !ok {
				unknown = true
				continue
			}
			publisher, _ := object["publisher"].(string)
			name, _ := object["name"].(string)
			version, _ := object["version"].(string)
			if strings.EqualFold(publisher+"."+name, c.Equals) {
				versions = append(versions, version)
			}
		}
		if unknown {
			versions = append(versions, "")
		}
		if len(versions) == 0 {
			out.Status = "absent"
			out.Detail = "The named extension was not observed in the inspected directory. Past installations and other profiles are not covered."
			return out
		}
	}
	if len(versions) == 0 {
		if excluded {
			out.Status = "absent"
			out.Detail = "The signed policy records a CVE-specific fix for the exact installed package provenance and version."
		}
		return out
	}
	out.Status = "absent"
	for _, v := range versions {
		status := affectedVersion(v, c.Ranges)
		if len(c.Versions) > 0 {
			status = "unknown"
			if numericRelease.MatchString(v) {
				status = "absent"
				if slices.Contains(c.Versions, v) {
					status = "present"
				}
			}
		}
		if status == "present" {
			out.Status = "present"
			break
		}
		if status == "unknown" {
			out.Status = "unknown"
		}
	}
	observed := []string{}
	for _, v := range versions {
		if len(observed) == 4 {
			break
		}
		if numericRelease.MatchString(v) && len(v) <= 96 {
			observed = append(observed, v)
		} else {
			observed = append(observed, "unsupported release metadata")
		}
	}
	out.Detail = "Observed: " + strings.Join(observed, ", ") + ". Compared reviewed ranges; exploitation and past exposure are not established."
	return out
}
func observeArtifact(ctx context.Context, c model.Check, roots ObservationRoots) model.Evidence {
	out := model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "The scoped file could not be inspected."}
	if ctx.Err() != nil {
		return out
	}
	root := roots.Home
	if strings.HasPrefix(c.Kind, "workspace_") {
		root = roots.Workspace
	}
	if c.Kind == "workspace_file_md5" || c.Kind == "user_file_sha256" {
		dir, e := os.OpenRoot(root)
		if e != nil {
			return out
		}
		defer dir.Close()
		md, sha, _, e := inspector.Fingerprint(ctx, dir, c.Path, inspector.MaxHashBytes)
		if errors.Is(e, os.ErrNotExist) {
			out.Status = "absent"
			out.Detail = "The named file was not observed in the selected scope. This does not exclude prior compromise."
			return out
		}
		if e != nil {
			out.Detail = "Fingerprint could not be completed: file unreadable, changed, non-regular or larger than 64 MiB."
			return out
		}
		match := false
		if c.Kind == "workspace_file_md5" {
			for _, v := range c.Hashes {
				match = match || strings.EqualFold(v, md)
			}
		} else {
			match = strings.EqualFold(c.Equals, sha)
		}
		out.Status = "absent"
		if match {
			out.Status = "present"
		}
		out.Detail = "Compared a streamed file fingerprint with reviewed indicators. A match does not establish that the file executed."
		if roots.warningLookup != nil {
			attribute, value := "sha256", sha
			if c.Kind == "workspace_file_md5" {
				attribute, value = "md5", md
			}
			contextResult, err := warningmatcher.Check(ctx, roots.warningLookup, attribute, value)
			if err != nil {
				out.Detail += " Warning-list context could not be checked."
			} else {
				if len(contextResult.Matches) > 4 {
					contextResult.Matches = contextResult.Matches[:4]
					contextResult.Truncated = true
				}
				out.WarningContext = &contextResult
				if len(contextResult.Matches) > 0 {
					out.Detail += " This fingerprint also appears in a warning list. Review the conflicting evidence; the IOC result is retained."
				}
			}
		}
		return out
	}
	raw, status := readObservation(root, c.Path)
	if status != "read" {
		out.Status = status
		if status == "absent" {
			out.Detail = "The named file was not observed in the selected scope. This does not exclude prior compromise."
		}
		return out
	}
	match := strings.Contains(string(raw), c.Equals)
	out.Status = "absent"
	if match {
		out.Status = "present"
	}
	out.Detail = "Compared the scoped file with a reviewed indicator or configuration marker. File contents, credentials and keys were not retained."
	return out
}
func runObservations(ctx context.Context, r model.Result, s inventory.Snapshot, recipe model.Recipe, roots ObservationRoots, emit func(string, string, string, string)) model.Result {
	r.Version = 2
	if roots.Workspace != "" {
		r.Scope = roots.Workspace
	}
	r.RecipeID = recipe.ID
	r.RecipeRevision = recipe.Revision
	r.VersionStatus = "not_checked"
	r.ConfigurationStatus = "not_checked"
	r.Compromise = "not_checked"
	// Each axis is an OR of observations. Unknown observations never cancel a positive.
	combine := func(previous, status string) string {
		if previous == "present" || status == "present" {
			return "present"
		}
		if previous == "unknown" || status != "absent" {
			return "unknown"
		}
		return "absent"
	}
	for _, c := range recipe.Checks {
		emit(c.ID, c.Kind, "running", "Reading a reviewed local observation.")
		var ev model.Evidence
		needsWorkspace := strings.HasPrefix(c.Kind, "workspace_")
		for _, location := range c.Locations {
			needsWorkspace = needsWorkspace || location.Root == "workspace"
		}
		if needsWorkspace && roots.Workspace == "" {
			ev = model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "Not checked: no folder was selected. Use the separate folder check to inspect this configuration."}
		} else if c.MinimumVersion() == 3 {
			ev = observeMetadata(ctx, s, c, roots)
		} else if c.Purpose == "version" {
			ev = observeVersion(s, c, roots)
		} else {
			ev = observeArtifact(ctx, c, roots)
		}
		r.Evidence = append(r.Evidence, ev)
		emit(c.ID, c.Kind, ev.Status, ev.Detail)
		switch c.Purpose {
		case "version":
			if r.VersionStatus == "not_checked" {
				r.VersionStatus = ev.Status
			} else {
				r.VersionStatus = combine(r.VersionStatus, ev.Status)
			}
		case "configuration":
			if r.ConfigurationStatus == "not_checked" {
				r.ConfigurationStatus = ev.Status
			} else {
				r.ConfigurationStatus = combine(r.ConfigurationStatus, ev.Status)
			}
		case "indicator":
			if r.Compromise == "not_checked" {
				r.Compromise = ev.Status
			} else {
				r.Compromise = combine(r.Compromise, ev.Status)
			}
		}
		if ev.Status == "unknown" {
			r.CoverageGaps++
		}
	}
	r.Status = "needs_review"
	r.Summary = "Review the guidance. This check does not establish whether an attack occurred."
	switch {
	case r.Compromise == "present":
		r.Status = "indicators_observed"
		r.Summary = "A published suspicious trace was found. Review the evidence and investigate; this alone does not establish the full extent of compromise."
	case r.VersionStatus == "present":
		r.Status = "vulnerable_version"
		r.Matches = 1
		r.Summary = "An affected version was found. Update it using the guidance. Exploitation has not been established."
	case r.ConfigurationStatus == "present":
		r.Summary = "A configuration marker needs review. Its presence alone is not proof of malicious activity."
	case r.CoverageGaps > 0:
		r.Status = "inconclusive"
		r.Summary = "Some observations could not be completed. Review the scope and guidance."
	case r.VersionStatus == "absent" && r.Compromise == "not_checked" && r.ConfigurationStatus == "not_checked":
		r.Status = "not_observed"
		r.Summary = "No affected version found in the inspected software. Other copies and past exposure are not covered."
	case r.Compromise == "not_checked" && r.VersionStatus == "absent" && r.ConfigurationStatus == "absent":
		r.Status = "condition_not_observed"
		r.Summary = "No affected build or reviewed unsafe condition was observed in the inspected metadata. Other runtime settings and prior compromise are not excluded."
	case r.Compromise == "not_checked":
		r.Summary = "No reviewed unsafe condition was observed in the inspected metadata. Runtime overrides and prior compromise are not excluded."
	default:
		r.Summary = "No published indicators found in the inspected files. This does not rule out compromise or earlier exposure."
	}
	if r.Compromise == "present" {
		r.Compromise = "indicators_observed"
	} else if r.Compromise == "absent" {
		r.Compromise = "indicators_not_observed"
	}
	r.FinishedAt = time.Now().UTC()
	return r
}

// Metadata may contain inert arrays (commands, keywords, contributed settings).
// Unlike configuration booleans, extension metadata must accept these without
// executing contributions. Duplicate keys at every level remain ambiguous.
func metadataValue(d *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("metadata nesting limit")
	}
	token, e := d.Token()
	if e != nil {
		return nil, e
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return token, nil
	}
	switch delimiter {
	case '{':
		object := map[string]any{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return nil, e
			}
			name, ok := key.(string)
			if !ok {
				return nil, errors.New("invalid metadata key")
			}
			if _, exists := object[name]; exists {
				return nil, errors.New("duplicate metadata key")
			}
			v, e := metadataValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			object[name] = v
		}
		_, e = d.Token()
		return object, e
	case '[':
		array := []any{}
		for d.More() {
			if len(array) >= 8192 {
				return nil, errors.New("metadata array limit")
			}
			v, e := metadataValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			array = append(array, v)
		}
		_, e = d.Token()
		return array, e
	default:
		return nil, errors.New("invalid metadata delimiter")
	}
}
