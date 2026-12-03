// Package projectscan performs bounded, offline static inspection. It never
// follows instructions, executes files, expands archives, or opens network sockets.
package projectscan

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"shixpeer.com/ward/internal/atomicfile"
	model "shixpeer.com/ward/pkg/projectscan"
)

const MaxHashBytes int64 = 64 << 20
const MaxTotalBytes int64 = 256 << 20
const MaxTextBytes int64 = 512 << 10
const MaxFiles = 5000
const MaxEntries = 20000
const MaxFindings = 100

type Finding struct {
	RuleID     string   `json:"rule_id"`
	Title      string   `json:"title"`
	Path       string   `json:"path"`
	Line       int      `json:"line,omitempty"`
	Kind       string   `json:"kind"`
	Reason     string   `json:"reason"`
	Advice     string   `json:"advice"`
	References []string `json:"references"`
}
type Result struct {
	Pending             bool      `json:"pending,omitempty"`
	Version             int       `json:"version"`
	PolicyRevision      int       `json:"policy_revision"`
	PublicationRevision int64     `json:"publication_revision"`
	Root                string    `json:"root"`
	StartedAt           time.Time `json:"started_at"`
	FinishedAt          time.Time `json:"finished_at"`
	Status              string    `json:"status"`
	Files               int       `json:"files"`
	Bytes               int64     `json:"bytes"`
	Excluded            int       `json:"excluded"`
	Unchecked           int       `json:"unchecked"`
	Warnings            []string  `json:"warnings"`
	Findings            []Finding `json:"findings"`
	ExcludeDirectories  []string  `json:"exclude_directories"`
}
type Event struct {
	Type   string  `json:"type"`
	Files  int     `json:"files,omitempty"`
	Result *Result `json:"result,omitempty"`
}
type compiled struct {
	rule            model.Rule
	paths, patterns []*regexp.Regexp
}

// Fingerprint streams regular files through a confined root with a strict limit.
// A file that changes while being read is not accepted as a completed observation.
func Fingerprint(ctx context.Context, root *os.Root, name string, limit int64) (string, string, int64, error) {
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", "", 0, e
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Size() > limit {
		return "", "", 0, errors.New("fingerprint file is not regular or exceeds limit")
	}
	m, s := md5.New(), sha256.New()
	buf := make([]byte, 64<<10)
	var n int64
	for {
		if e = ctx.Err(); e != nil {
			return "", "", n, e
		}
		remaining := limit - n
		if remaining == 0 {
			break
		}
		chunk := buf
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		k, err := f.Read(chunk)
		n += int64(k)
		if n > limit {
			return "", "", n, errors.New("fingerprint limit reached")
		}
		if k > 0 {
			m.Write(buf[:k])
			s.Write(buf[:k])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", "", n, err
		}
	}
	after, e := f.Stat()
	if e != nil || n != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", "", n, errors.New("file changed during inspection")
	}
	return hex.EncodeToString(m.Sum(nil)), hex.EncodeToString(s.Sum(nil)), n, nil
}
func Run(ctx context.Context, rootPath string, p *model.Policy, revision int64, emit func(Event)) (Result, error) {
	return run(ctx, rootPath, p, revision, emit, nil)
}
func run(ctx context.Context, rootPath string, p *model.Policy, revision int64, emit func(Event), names []string) (Result, error) {
	r := Result{Version: 1, PublicationRevision: revision, StartedAt: time.Now().UTC(), Status: "incomplete", Findings: []Finding{}, Warnings: []string{}}
	if p == nil {
		return r, errors.New("this signed Beacon database has no project inspection rules; update the database or choose a source that publishes them")
	}
	if e := p.Validate(); e != nil {
		return r, e
	}
	absolute, e := filepath.Abs(rootPath)
	if e != nil || rootPath == "" {
		return r, errors.New("choose a project or skill folder")
	}
	r.Root = absolute
	r.PolicyRevision = p.Revision
	r.ExcludeDirectories = p.ExcludeDirectories
	root, e := os.OpenRoot(absolute)
	if e != nil {
		return r, e
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	rules := make([]compiled, 0, len(p.Rules))
	for _, rule := range p.Rules {
		c := compiled{rule: rule}
		for _, v := range rule.Paths {
			x, _ := model.Glob(v)
			c.paths = append(c.paths, x)
		}
		for _, v := range rule.Patterns {
			x, _ := regexp.Compile(v)
			c.patterns = append(c.patterns, x)
		}
		rules = append(rules, c)
	}
	excluded := map[string]bool{}
	for _, v := range p.ExcludeDirectories {
		excluded[v] = true
	}
	entries := 0
	warn := func(v string) {
		for _, old := range r.Warnings {
			if old == v {
				return
			}
		}
		if len(r.Warnings) < 16 {
			r.Warnings = append(r.Warnings, v)
		}
	}
	stop := errors.New("inspection budget reached")
	visit := func(name string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		entries++
		if entries > MaxEntries {
			warn("Folder entry limit reached; remaining entries were not checked.")
			return stop
		}
		if err != nil {
			r.Unchecked++
			warn("Some files or folders could not be read.")
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			r.Unchecked++
			warn("Symbolic links were not followed.")
			return nil
		}
		if d.IsDir() {
			if name != "." && strings.Count(name, "/") >= 12 {
				r.Excluded++
				warn("Folders deeper than 12 levels were not inspected.")
				return fs.SkipDir
			}
			if name != "." && excluded[d.Name()] {
				r.Excluded++
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			r.Unchecked++
			return nil
		}
		r.Files++
		if r.Files > MaxFiles {
			warn("File limit reached; remaining files were not checked.")
			return stop
		}
		if emit != nil && (r.Files == 1 || r.Files%25 == 0) {
			emit(Event{Type: "progress", Files: r.Files})
		}
		var selected []compiled
		hashNeeded, textNeeded := false, false
		for _, c := range rules {
			for _, pattern := range c.paths {
				if pattern.MatchString(name) {
					selected = append(selected, c)
					hashNeeded = hashNeeded || len(c.rule.Hashes) > 0
					textNeeded = textNeeded || len(c.patterns) > 0
					break
				}
			}
		}
		if len(selected) == 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			r.Unchecked++
			return nil
		}
		size := info.Size()
		if size < 0 || r.Bytes+size > MaxTotalBytes {
			warn("Read budget reached; remaining files were not checked.")
			return stop
		}
		var md, sha string
		var raw []byte
		if hashNeeded {
			if size > MaxHashBytes {
				r.Unchecked++
				warn("Files larger than 64 MiB were not fingerprinted.")
			} else {
				var n int64
				md, sha, n, err = Fingerprint(ctx, root, name, min(MaxHashBytes, MaxTotalBytes-r.Bytes))
				r.Bytes += n
				if err != nil {
					r.Unchecked++
					warn("Some fingerprints could not be read reliably.")
				}
			}
		}
		if textNeeded {
			if size > MaxTextBytes {
				r.Unchecked++
				warn("Text files larger than 512 KiB were not analysed for patterns.")
			} else if r.Bytes+size > MaxTotalBytes {
				warn("Read budget reached.")
				return stop
			} else {
				f, er := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
				if er == nil {
					st, se := f.Stat()
					if se == nil && st.Mode().IsRegular() && st.Size() <= MaxTextBytes && st.Size() <= MaxTotalBytes-r.Bytes {
						raw, er = io.ReadAll(io.LimitReader(f, min(MaxTextBytes, MaxTotalBytes-r.Bytes)))
						r.Bytes += int64(len(raw))
						after, ae := f.Stat()
						if ae != nil || after.Size() != st.Size() || int64(len(raw)) != st.Size() || !after.ModTime().Equal(st.ModTime()) {
							er = errors.New("file changed")
						}
					} else {
						er = errors.New("not a text candidate")
					}
					f.Close()
				}
				if er != nil || len(raw) > int(MaxTextBytes) || !utf8.Valid(raw) || strings.IndexByte(string(raw), 0) >= 0 {
					raw = nil
					r.Unchecked++
					warn("Some text candidates were unreadable, binary or changed during inspection.")
				}
			}
		}
		for _, c := range selected {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			match := false
			line := 0
			kind := "review"
			if len(c.rule.Hashes) > 0 {
				digest := sha
				if c.rule.Algorithm == "md5" {
					digest = md
				}
				for _, v := range c.rule.Hashes {
					match = match || (digest != "" && digest == v)
				}
				kind = "indicator"
			} else if raw != nil {
				match = true
				for _, pattern := range c.patterns {
					at := pattern.FindIndex(raw)
					if at == nil {
						match = false
						break
					}
					if line == 0 {
						line = 1 + strings.Count(string(raw[:at[0]]), "\n")
					}
				}
			}
			if match {
				if len(r.Findings) >= MaxFindings {
					warn("Finding limit reached; additional matches were not listed.")
					return stop
				}
				r.Findings = append(r.Findings, Finding{c.rule.ID, c.rule.Title, name, line, kind, c.rule.Reason, c.rule.Advice, c.rule.References})
			}
		}
		return nil
	}
	if names == nil {
		e = walk(root, visit)
	} else {
		for _, name := range names {
			info, err := root.Lstat(name)
			var entry fs.DirEntry
			if err == nil {
				entry = fs.FileInfoToDirEntry(info)
			}
			if e = visit(name, entry, err); e != nil {
				break
			}
		}
	}
	if e != nil && e != stop {
		if errors.Is(e, context.Canceled) {
			return r, e
		}
		r.Unchecked++
		warn("Inspection stopped before all files were checked.")
	}
	r.Status = "no_matches"
	if len(r.Warnings) > 0 || r.Unchecked > 0 {
		r.Status = "incomplete"
	}
	if len(r.Findings) > 0 {
		r.Status = "review"
	}
	for _, f := range r.Findings {
		if f.Kind == "indicator" {
			r.Status = "indicator"
		}
	}
	r.FinishedAt = time.Now().UTC()
	return r, nil
}

// Read directory entries in bounded chunks rather than materialising an entire directory.
func walk(root *os.Root, visit func(string, fs.DirEntry, error) error) error {
	var descend func(string) error
	descend = func(dir string) error {
		f, e := root.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return visit(dir, nil, e)
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.IsDir() {
			return visit(dir, nil, errors.New("directory changed"))
		}
		for {
			entries, e := f.ReadDir(64)
			for _, d := range entries {
				name := d.Name()
				if dir != "." {
					name = dir + "/" + name
				}
				err := visit(name, d, nil)
				if err == fs.SkipDir {
					continue
				}
				if err != nil {
					return err
				}
				if d.IsDir() {
					if err = descend(name); err != nil {
						return err
					}
				}
			}
			if e == io.EOF {
				return nil
			}
			if e != nil {
				return visit(dir, nil, e)
			}
		}
	}
	return descend(".")
}
func Save(state string, r Result) error {
	dir := filepath.Join(state, "project-inspections")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return e
	}
	return atomicfile.Write(filepath.Join(dir, "latest.json"), raw, 0600)
}
