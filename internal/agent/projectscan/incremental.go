package projectscan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"shixpeer.com/ward/internal/atomicfile"
	model "shixpeer.com/ward/pkg/projectscan"
)

// Work is checkpointed between bounded batches. Only rule candidates have cached
// observations; ordinary source/assets are enumerated, never opened for content.
type projectWork struct {
	Path              string
	Offset            int
	Force             bool
	DirectoryModified int64
}
type observation struct {
	Size     int64
	Modified int64
	Result   Result
}
type projectIndex struct {
	Version      int
	Reconcile    bool
	Root, Policy string
	Work         []projectWork
	Observations map[string]observation
	Warnings     []string
	Files        int
	Started      time.Time
}

const maxIndexBytes = 64 << 20
const maxObservations = 100000
const batchEntries = 1000

// Incremental advances one local batch. A nil changes slice reconciles metadata
// (startup, explicit check or lost events); an empty slice only resumes work.
// Named file changes bypass directory traversal entirely. Directory events
// reconcile that subtree, including removals and renames.
func Incremental(ctx context.Context, state, rootPath string, p *model.Policy, revision int64, changes []string) (Result, error) {
	if p == nil {
		return Result{}, errors.New("signed project rules unavailable")
	}
	if err := p.Validate(); err != nil {
		return Result{}, err
	}
	absolute, err := filepath.Abs(rootPath)
	if err != nil {
		return Result{}, err
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return Result{}, err
	}
	defer root.Close()
	rawPolicy, _ := json.Marshal(p)
	digest := sha256.Sum256(rawPolicy)
	identity := sha256.Sum256([]byte(absolute))
	dir := filepath.Join(state, "project-inspections", "indexes")
	file := filepath.Join(dir, hex.EncodeToString(identity[:])+".json")
	idx := projectIndex{Version: 1, Root: absolute, Policy: hex.EncodeToString(digest[:]), Observations: map[string]observation{}, Started: time.Now().UTC()}
	if st, e := os.Stat(file); e == nil {
		if st.Size() > maxIndexBytes {
			return Result{}, errors.New("project index exceeds its storage limit")
		}
		raw, e := os.ReadFile(file)
		if e != nil {
			return Result{}, e
		}
		var old projectIndex
		if e = json.Unmarshal(raw, &old); e != nil || old.Version != 1 || old.Root != absolute || len(old.Observations) > maxObservations {
			return Result{}, errors.New("saved project index is invalid; preserved without overwrite")
		}
		if old.Policy == idx.Policy {
			idx = old
		} else {
			changes = nil
		}
	} else if !os.IsNotExist(e) {
		return Result{}, e
	} else {
		changes = nil
	}
	if idx.Observations == nil {
		idx.Observations = map[string]observation{}
	}
	excluded := map[string]bool{}
	for _, name := range p.ExcludeDirectories {
		excluded[name] = true
	}
	allowed := func(name string) bool {
		if name == "." {
			return true
		}
		if !fs.ValidPath(name) || len(name) > 4096 || !utf8.ValidString(name) {
			return false
		}
		for _, part := range strings.Split(name, "/") {
			if excluded[part] {
				return false
			}
		}
		return true
	}
	if changes == nil && len(idx.Work) > 0 {
		// Finish the saved pass first, then reconcile metadata for missed events.
		idx.Reconcile = true
		changes = []string{}
	}
	var paths []string
	if changes == nil {
		paths = []string{"."}
		idx.Warnings = nil
	} else {
		paths = changes
	}
	if len(paths) > 1024 {
		return Result{}, errors.New("too many changed project paths")
	}
	for _, name := range paths {
		if !allowed(name) {
			continue
		}
		// Replace overlapping unfinished work, retaining independent subtrees.
		filtered := idx.Work[:0]
		for _, item := range idx.Work {
			if name != "." && item.Path != name && !strings.HasPrefix(item.Path, name+"/") {
				filtered = append(filtered, item)
			}
		}
		idx.Work = append(filtered, projectWork{Path: name, Force: changes != nil})
		// Remove vanished descendants. Existing metadata remains cached until read.
		for candidate := range idx.Observations {
			if name == "." || candidate == name || strings.HasPrefix(candidate, name+"/") {
				st, e := root.Lstat(candidate)
				if os.IsNotExist(e) || (e == nil && !st.Mode().IsRegular()) {
					delete(idx.Observations, candidate)
				}
			}
		}
	}
	patterns := make([]compiled, 0, len(p.Rules))
	for _, rule := range p.Rules {
		c := compiled{rule: rule}
		for _, pattern := range rule.Paths {
			re, _ := model.Glob(pattern)
			c.paths = append(c.paths, re)
		}
		patterns = append(patterns, c)
	}
	candidate := func(name string) bool {
		for _, rule := range patterns {
			for _, re := range rule.paths {
				if re.MatchString(name) {
					return true
				}
			}
		}
		return false
	}
	deadline := time.Now().Add(2 * time.Second)
	processed := 0
	warn := func(v string) {
		for _, old := range idx.Warnings {
			if old == v {
				return
			}
		}
		if len(idx.Warnings) < 16 {
			idx.Warnings = append(idx.Warnings, v)
		}
	}
	for len(idx.Work) > 0 && processed < batchEntries && time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		last := len(idx.Work) - 1
		item := idx.Work[last]
		if !allowed(item.Path) {
			if len(item.Path) > 4096 || !utf8.ValidString(item.Path) {
				warn("Some paths exceed the supported path format and were not checked.")
			}
			idx.Work = idx.Work[:last]
			continue
		}
		st, e := root.Lstat(item.Path)
		if os.IsNotExist(e) {
			delete(idx.Observations, item.Path)
			idx.Work = idx.Work[:last]
			continue
		}
		if e != nil {
			warn("Some project paths could not be read.")
			idx.Work = idx.Work[:last]
			continue
		}
		if st.IsDir() {
			if item.Offset > 0 && item.DirectoryModified != st.ModTime().UnixNano() {
				item.Offset = 0
				idx.Work[last].Offset = 0
			}
			idx.Work[last].DirectoryModified = st.ModTime().UnixNano()
			f, e := root.OpenFile(item.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if e != nil {
				warn("Some project folders could not be read.")
				idx.Work = idx.Work[:last]
				continue
			}
			// Resume a directory without loading it into memory. Offsets count entries;
			// changes arriving during enumeration schedule a fresh subtree reconciliation.
			remaining := item.Offset
			for remaining > 0 && e == nil {
				var entries []fs.DirEntry
				entries, e = f.ReadDir(min(remaining, 256))
				remaining -= len(entries)
			}
			var entries []fs.DirEntry
			if e == nil {
				entries, e = f.ReadDir(min(64, batchEntries-processed))
			}
			after, statError := f.Stat()
			moved := statError != nil || !after.ModTime().Equal(st.ModTime())
			f.Close()
			if moved {
				idx.Work[last].Offset = 0
				continue
			}
			if e != nil && e != io.EOF {
				warn("Some project folders could not be enumerated.")
			}
			if len(entries) == 0 {
				idx.Work = idx.Work[:last]
				continue
			}
			idx.Work[last].Offset += len(entries)
			for _, d := range entries {
				name := d.Name()
				if item.Path != "." {
					name = item.Path + "/" + name
				}
				if allowed(name) {
					idx.Work = append(idx.Work, projectWork{Path: name})
				} else if len(name) > 4096 || !utf8.ValidString(name) {
					warn("Some paths exceed the supported path format and were not checked.")
				}
			}
			processed += len(entries)
			continue
		}
		idx.Work = idx.Work[:last]
		processed++
		if !st.Mode().IsRegular() {
			if st.Mode()&os.ModeSymlink != 0 {
				warn("Symbolic links were not followed.")
			}
			continue
		}
		if !candidate(item.Path) {
			continue
		}
		old, exists := idx.Observations[item.Path]
		if exists && !item.Force && old.Result.Unchecked == 0 && len(old.Result.Warnings) == 0 && old.Size == st.Size() && old.Modified == st.ModTime().UnixNano() {
			continue
		}
		if !exists && len(idx.Observations) >= maxObservations {
			warn("Project candidate index limit reached; some candidates were not checked.")
			continue
		}
		result, e := run(ctx, absolute, p, revision, nil, []string{item.Path})
		if e != nil {
			return Result{}, e
		}
		idx.Files++
		idx.Observations[item.Path] = observation{Size: st.Size(), Modified: st.ModTime().UnixNano(), Result: result}
	}
	if len(idx.Work) == 0 && idx.Reconcile {
		idx.Reconcile = false
		idx.Work = []projectWork{{Path: "."}}
	}
	result := Result{Version: 1, PolicyRevision: p.Revision, PublicationRevision: revision, Root: absolute, StartedAt: idx.Started, FinishedAt: time.Now().UTC(), Status: "no_matches", Warnings: append([]string{}, idx.Warnings...), Findings: []Finding{}, ExcludeDirectories: p.ExcludeDirectories, Files: len(idx.Observations), Pending: len(idx.Work) > 0}
	names := make([]string, 0, len(idx.Observations))
	for name := range idx.Observations {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := idx.Observations[name].Result
		result.Bytes += r.Bytes
		result.Unchecked += r.Unchecked
		for _, warning := range r.Warnings {
			found := false
			for _, old := range result.Warnings {
				found = found || old == warning
			}
			if !found && len(result.Warnings) < 16 {
				result.Warnings = append(result.Warnings, warning)
			}
		}
		for _, finding := range r.Findings {
			if len(result.Findings) < MaxFindings {
				result.Findings = append(result.Findings, finding)
			} else {
				result.Unchecked++
			}
		}
	}
	if result.Pending {
		result.Status = "checking"
	} else if result.Unchecked > 0 || len(result.Warnings) > 0 {
		result.Status = "incomplete"
	}
	if len(result.Findings) > 0 {
		result.Status = "review"
	}
	for _, f := range result.Findings {
		if f.Kind == "indicator" {
			result.Status = "indicator"
		}
	}
	raw, e := json.Marshal(idx)
	if e != nil {
		return Result{}, e
	}
	if len(raw) > maxIndexBytes {
		return Result{}, errors.New("project index storage limit reached; checkpoint not overwritten")
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return Result{}, e
	}
	if e = atomicfile.Write(file, raw, 0600); e != nil {
		return Result{}, e
	}
	return result, nil
}
