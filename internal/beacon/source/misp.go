package source

import (
	"context"
	"crypto/sha1" // Git object identity only, not a signature/trust decision.
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"shixpeer.com/ward/internal/atomicfile"
	model "shixpeer.com/ward/pkg/warninglists"
	"strings"
	"time"
)

type MISPWarningListsProvider struct{ documentSource }

var mispSHA = regexp.MustCompile(`^[a-f0-9]{40}$`)
var mispPath = regexp.MustCompile(`^lists/[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*/list\.json$`)

type mispTree struct {
	SHA       string `json:"sha"`
	Truncated bool   `json:"truncated"`
	Tree      []struct {
		Path string `json:"path"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
		Size int64  `json:"size"`
	} `json:"tree"`
}

func (p *MISPWarningListsProvider) Sync(ctx context.Context, _ string) (Batch, error) {
	dir, e := os.MkdirTemp("", "ward-misp-")
	if e != nil {
		return Batch{}, e
	}
	defer os.RemoveAll(dir)
	inputs, e := p.prepare(ctx, dir)
	if e != nil {
		return Batch{}, e
	}
	b := Batch{Full: true, FetchedAt: time.Now().UTC()}
	for _, in := range inputs {
		if e = Walk(ctx, in, func(a Advisory) error { b.Advisories = append(b.Advisories, a); return nil }); e != nil {
			return Batch{}, e
		}
	}
	return b, nil
}
func (p *MISPWarningListsProvider) prepare(ctx context.Context, cache string) ([]Input, error) {
	d := p.definition
	u, e := url.Parse(d.URL)
	if e != nil || u.Host != "api.github.com" || u.Path != "/repos/MISP/misp-warninglists/git/trees/main" || u.RawQuery != "recursive=1" {
		return nil, errors.New("MISP requires the explicit recursive upstream Git tree URL")
	}
	cache = filepath.Join(cache, "misp-warninglists-v1")
	if e = os.MkdirAll(cache, 0700); e != nil {
		return nil, e
	}
	treePath := filepath.Join(cache, "tree.json")
	var stamp struct {
		At time.Time `json:"at"`
	}
	_ = atomicfile.ReadJSON(filepath.Join(cache, "checked.json"), &stamp, 1024)
	raw, e := readMISP(treePath, 8<<20)
	if e != nil || stamp.At.IsZero() || time.Since(stamp.At) < 0 || time.Since(stamp.At) >= 24*time.Hour {
		treeDef := d
		treeDef.MaxBytes = 8 << 20
		in, err := cachedInput(ctx, treeDef, d.URL, cache)
		if err != nil {
			return nil, err
		}
		raw, e = readMISP(in.Path, 8<<20)
		if e != nil {
			return nil, e
		}
		var test mispTree
		if e = json.Unmarshal(raw, &test); e != nil || test.Truncated || !mispSHA.MatchString(test.SHA) {
			return nil, errors.New("invalid or incomplete MISP Git tree")
		}
		if e = atomicfile.Write(treePath, raw, 0600); e != nil {
			return nil, e
		}
		stamp.At = time.Now().UTC()
		if e = atomicfile.JSON(filepath.Join(cache, "checked.json"), stamp); e != nil {
			return nil, e
		}
	}
	var tree mispTree
	if len(raw) > 8<<20 || json.Unmarshal(raw, &tree) != nil || tree.Truncated || !mispSHA.MatchString(tree.SHA) {
		return nil, errors.New("invalid MISP cached tree")
	}
	keep := map[string]bool{"tree.json": true, "checked.json": true}
	treeHash := sha256.Sum256([]byte(d.URL))
	keep[hex.EncodeToString(treeHash[:])+".body"] = true
	keep[hex.EncodeToString(treeHash[:])+".json"] = true
	out := []Input{}
	seen := map[string]bool{}
	var total int64
	for _, entry := range tree.Tree {
		isList := mispPath.MatchString(entry.Path)
		isNotice := strings.HasPrefix(entry.Path, "doc/licenses/") && !strings.Contains(strings.TrimPrefix(entry.Path, "doc/licenses/"), "/") && strings.HasSuffix(entry.Path, ".txt")
		if !isList && !isNotice {
			continue
		}
		if entry.Type != "blob" || !mispSHA.MatchString(entry.SHA) || seen[entry.Path] || entry.Size < 1 || entry.Size > 64<<20 {
			return nil, errors.New("invalid MISP tree entry")
		}
		seen[entry.Path] = true
		total += entry.Size
		if total > 512<<20 || len(out) >= 512 {
			return nil, errors.New("MISP collection exceeds bounds")
		}
		path := filepath.Join(cache, entry.SHA+".blob")
		keep[entry.SHA+".blob"] = true
		data, e := readMISP(path, 64<<20)
		if e != nil || int64(len(data)) != entry.Size || !gitBlobMatches(data, entry.SHA) {
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			target := "https://raw.githubusercontent.com/MISP/misp-warninglists/" + tree.SHA + "/" + entry.Path
			def := d
			def.AllowedHosts = []string{"raw.githubusercontent.com"}
			def.MaxBytes = 64 << 20
			in, err := cachedInput(ctx, def, target, cache)
			if err != nil {
				return nil, err
			}
			data, e = readMISP(in.Path, 64<<20)
			if e != nil {
				return nil, e
			}
			if int64(len(data)) != entry.Size || !gitBlobMatches(data, entry.SHA) {
				return nil, errors.New("MISP Git blob identity rejected")
			}
			if e = atomicfile.Write(path, data, 0600); e != nil {
				return nil, e
			}
		}
		hash := sha256.Sum256(data)
		in := Input{Path: path, Digest: hex.EncodeToString(hash[:]), Kind: "misp-warninglist", Link: entry.Path}
		if isNotice {
			in.Kind = "misp-notice"
		}
		if budget, _ := ctx.Value(downloadKey{}).(*downloadBudget); budget != nil {
			in, e = budget.pin(path, entry.SHA, in.Digest)
			if e != nil {
				return nil, e
			}
			in.Kind = "misp-warninglist"
			if isNotice {
				in.Kind = "misp-notice"
			}
			in.Link = entry.Path
		}
		in.Kinds = []string{tree.SHA}
		if e = Walk(ctx, in, func(Advisory) error { return nil }); e != nil {
			return nil, e
		}
		out = append(out, in)
	}
	if len(out) == 0 {
		return nil, errors.New("MISP tree contains no lists")
	}
	files, err := os.ReadDir(cache)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if !file.IsDir() && !keep[file.Name()] {
			if err = os.Remove(filepath.Join(cache, file.Name())); err != nil {
				return nil, err
			}
		}
	}
	out[0].Dependencies = append(out[0].Dependencies, treePath, filepath.Join(cache, "checked.json"))
	return out, nil
}
func gitBlobMatches(b []byte, want string) bool {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)) == want
}
func streamMISP(r io.Reader, path string, notice bool, emit func(Advisory) error, revisions ...string) error {
	limit := int64(64 << 20)
	if notice {
		limit = 256 << 10
	}
	b, e := io.ReadAll(io.LimitReader(r, limit+1))
	if e != nil {
		return e
	}
	if int64(len(b)) > limit {
		return errors.New("MISP document exceeds bound")
	}
	if notice {
		return emit(Advisory{ID: "MISP-NOTICE:" + filepath.Base(path), WarningNotice: string(b)})
	}
	if !mispPath.MatchString(path) {
		return errors.New("invalid MISP list path")
	}
	var list model.List
	if e = json.Unmarshal(b, &list); e != nil {
		return e
	}
	if e = list.Validate(); e != nil {
		return e
	}
	revision := "main"
	if len(revisions) == 1 && mispSHA.MatchString(revisions[0]) {
		revision = revisions[0]
	}
	id := strings.Split(path, "/")[1]
	return emit(Advisory{ID: id, WarningList: &list, References: []string{"https://github.com/MISP/misp-warninglists/blob/" + revision + "/" + path}})
}

func readMISP(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("MISP cache file exceeds bound")
	}
	return io.ReadAll(io.LimitReader(f, limit+1))
}
