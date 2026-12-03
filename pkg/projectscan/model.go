// Package projectscan defines inert rules for the local project/skill inspector.
package projectscan

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
)

type Policy struct {
	Version            int      `json:"version"`
	Revision           int      `json:"revision"`
	ExcludeDirectories []string `json:"exclude_directories"`
	Rules              []Rule   `json:"rules"`
}
type Rule struct {
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Reason string   `json:"reason"`
	Advice string   `json:"advice"`
	Paths  []string `json:"paths"`
	// All patterns must match the same file. They are Go RE2, never code.
	Patterns   []string `json:"patterns,omitempty"`
	Algorithm  string   `json:"algorithm,omitempty"`
	Hashes     []string `json:"hashes,omitempty"`
	References []string `json:"references"`
}

var id = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)

func (p *Policy) Validate() error {
	if p == nil {
		return nil
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 128<<10 || p.Version != 1 || p.Revision < 1 || len(p.Rules) < 1 || len(p.Rules) > 128 || len(p.ExcludeDirectories) > 32 {
		return errors.New("unsupported project inspection policy or limits")
	}
	for _, v := range p.ExcludeDirectories {
		if v == "" || v == "." || v == ".." || strings.ContainsAny(v, "/\\\x00") || len(v) > 80 {
			return errors.New("invalid directory exclusion")
		}
	}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if !id.MatchString(r.ID) || seen[r.ID] || !text(r.Title, 120) || !text(r.Reason, 512) || !text(r.Advice, 512) || len(r.Paths) == 0 || len(r.Paths) > 32 || len(r.References) == 0 || len(r.References) > 4 {
			return errors.New("invalid project inspection rule")
		}
		seen[r.ID] = true
		for _, v := range r.Paths {
			if _, e := Glob(v); e != nil {
				return e
			}
		}
		if (len(r.Patterns) > 0) == (len(r.Hashes) > 0) || len(r.Patterns) > 8 || len(r.Hashes) > 256 {
			return errors.New("rule requires patterns or fingerprints")
		}
		for _, v := range r.Patterns {
			if len(v) > 2048 {
				return errors.New("pattern too long")
			}
			if _, e := regexp.Compile(v); e != nil {
				return e
			}
		}
		if len(r.Patterns) > 0 && r.Algorithm != "" {
			return errors.New("unexpected fingerprint algorithm")
		}
		for _, v := range r.Hashes {
			n := 64
			if r.Algorithm == "md5" {
				n = 32
			} else if r.Algorithm != "sha256" {
				return errors.New("unsupported fingerprint algorithm")
			}
			if len(v) != n || strings.Trim(v, "0123456789abcdef") != "" {
				return errors.New("invalid fingerprint")
			}
		}
		for _, v := range r.References {
			u, e := url.Parse(v)
			if e != nil || len(v) > 1024 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return errors.New("invalid rule source")
			}
		}
	}
	return nil
}
func text(v string, n int) bool { return v != "" && len(v) <= n && !strings.ContainsAny(v, "\x00\r\n") }

// Glob supports *, ?, and **/ across relative paths, with no traversal.
func Glob(v string) (*regexp.Regexp, error) {
	if len(v) > 256 || v == "" || strings.HasPrefix(v, "/") || strings.ContainsAny(v, "\\\x00\r\n") {
		return nil, errors.New("invalid rule path")
	}
	for _, s := range strings.Split(v, "/") {
		if s == ".." || s == "." || s == "" {
			return nil, errors.New("invalid rule path segment")
		}
	}
	if path.IsAbs(v) {
		return nil, errors.New("absolute rule path")
	}
	var b strings.Builder
	b.WriteString("^")
	runes := []rune(v)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if i+2 < len(runes) && runes[i+1] == '*' && runes[i+2] == '/' {
				b.WriteString("(?s:.*/)?")
				i += 2
			} else if i+1 < len(runes) && runes[i+1] == '*' {
				b.WriteString("(?s:.*)")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}
func Load(file string) (*Policy, error) {
	if file == "" {
		return nil, nil
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (128<<10)+1))
	if e != nil || len(b) > 128<<10 {
		return nil, errors.New("project policy too large")
	}
	var p Policy
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&p); e != nil {
		return nil, e
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing project policy")
	}
	return &p, p.Validate()
}
