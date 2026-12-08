// Package warninglists defines contextual IOC matches, never allowlist verdicts.
package warninglists

import (
	"encoding/hex"
	"errors"
	"golang.org/x/net/idna"
	"net/netip"
	"net/url"
	"strings"
)

const Prefix = "warninglists:v1:"

type List struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Version     int64    `json:"version"`
	Type        string   `json:"type"`
	Category    string   `json:"category,omitempty"`
	Attributes  []string `json:"matching_attributes,omitempty"`
	Entries     []string `json:"list"`
}
type Metadata struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Version        int64    `json:"version"`
	Type           string   `json:"type"`
	Category       string   `json:"category"`
	Attributes     []string `json:"matching_attributes,omitempty"`
	SourceURL      string   `json:"source_url"`
	License        string   `json:"license"`
	Supported      bool     `json:"supported"`
	Entries        int      `json:"entries"`
	InvalidEntries int      `json:"invalid_entries,omitempty"`
}
type Entry struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}
type Match struct {
	Metadata
	Entry string `json:"entry"`
}
type Result struct {
	Version     int     `json:"version"`
	Coverage    string  `json:"coverage"`
	Assessment  string  `json:"assessment"`
	Matches     []Match `json:"matches"`
	Truncated   bool    `json:"truncated,omitempty"`
	Explanation string  `json:"explanation"`
}

func (l *List) Validate() error {
	if l.Type == "" {
		l.Type = "string"
	}
	if l.Category == "" {
		l.Category = "false_positive"
	}
	if l.Name == "" || len(l.Name) > 512 || len(l.Description) > 8192 || l.Version < 1 || len(l.Entries) > 2000000 || len(l.Attributes) > 64 || (l.Category != "false_positive" && l.Category != "known") {
		return errors.New("invalid MISP warning list metadata or limits")
	}
	for _, a := range l.Attributes {
		if a == "" || len(a) > 64 {
			return errors.New("invalid MISP attribute")
		}
	}
	return nil
}
func Supported(t string) bool { return t == "string" || t == "hostname" || t == "cidr" }
func Domain(s string) (string, error) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "."), ".")
	v, e := idna.Lookup.ToASCII(s)
	v = strings.ToLower(v)
	if e != nil || v == "" || len(v) > 253 || strings.ContainsAny(v, "/:@*\\ \x00\r\n") {
		return "", errors.New("invalid hostname")
	}
	for _, label := range strings.Split(v, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid hostname character")
			}
		}
	}
	return v, nil
}
func Exact(s string) string {
	// Hash hex is case-insensitive; other MISP string matching stays exact.
	if len(s) == 32 || len(s) == 40 || len(s) == 64 || len(s) == 128 {
		if _, e := hex.DecodeString(s); e == nil {
			return strings.ToLower(s)
		}
	}
	if ip, e := netip.ParseAddr(s); e == nil && ip.Zone() == "" {
		return ip.Unmap().String()
	}
	return s
}
func EntryKey(t, v string) (string, string, error) {
	if len(v) == 0 || len(v) > 2048 || strings.ContainsAny(v, "\x00\r\n") {
		return "", "", errors.New("invalid warning-list value")
	}
	switch t {
	case "string":
		v = Exact(v)
		return Prefix + "exact:" + v, v, nil
	case "hostname":
		d, e := Domain(v)
		return Prefix + "host:" + d, d, e
	case "cidr":
		p, e := netip.ParsePrefix(v)
		if e != nil {
			ip, x := netip.ParseAddr(v)
			if x != nil {
				return "", "", e
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Addr().Zone() != "" {
			return "", "", errors.New("IP zones are unsupported")
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return "", "", errors.New("ambiguous mapped CIDR")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		v = p.Masked().String()
		return Prefix + "net:" + v, v, nil
	}
	return "", "", errors.New("unsupported warning-list matching type")
}
func CandidateKeys(attribute, value string) ([]string, error) {
	allowed := map[string]bool{"ip-src": true, "ip-dst": true, "domain": true, "hostname": true, "url": true, "md5": true, "sha1": true, "sha256": true, "sha512": true}
	if !allowed[attribute] || len(value) == 0 || len(value) > 2048 || strings.ContainsAny(value, "\x00\r\n") {
		return nil, errors.New("unsupported IOC attribute or invalid value")
	}
	keys := []string{Prefix + "exact:" + Exact(value)}
	if attribute == "ip-src" || attribute == "ip-dst" {
		ip, e := netip.ParseAddr(value)
		bits := 0
		if e != nil {
			_, normal, x := EntryKey("cidr", value)
			if x != nil {
				return nil, errors.New("invalid IP/CIDR")
			}
			p, x := netip.ParsePrefix(normal)
			if x != nil {
				return nil, x
			}
			ip = p.Addr()
			bits = p.Bits()
		} else {
			ip = ip.Unmap()
			bits = ip.BitLen()
		}
		if ip.Zone() != "" {
			return nil, errors.New("invalid IP zone")
		}
		for n := bits; n >= 0; n-- {
			keys = append(keys, Prefix+"net:"+netip.PrefixFrom(ip, n).Masked().String())
		}
		return keys, nil
	}
	if attribute == "domain" || attribute == "hostname" || attribute == "url" {
		domain := value
		if attribute == "url" {
			u, e := url.Parse(value)
			if e != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
				return nil, errors.New("invalid indicator URL")
			}
			domain = u.Hostname()
		}
		d, e := Domain(domain)
		if e != nil {
			return nil, e
		}
		// Match DNS label boundaries, never arbitrary substrings or sibling suffixes.
		for {
			keys = append(keys, Prefix+"host:"+d)
			i := strings.IndexByte(d, '.')
			if i < 0 {
				break
			}
			d = d[i+1:]
		}
	} else {
		expected := map[string]int{"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}[attribute]
		if len(value) != expected {
			return nil, errors.New("invalid hash length")
		}
		if _, e := hex.DecodeString(value); e != nil {
			return nil, e
		}
	}
	return keys, nil
}

func (r Result) Validate() error {
	if r.Version != 1 || len(r.Matches) > 32 || len(r.Explanation) > 512 {
		return errors.New("invalid warning-list context")
	}
	if r.Coverage != "available" && r.Coverage != "unavailable" {
		return errors.New("invalid context coverage")
	}
	if r.Assessment != "unknown" && r.Assessment != "no_context_match" && r.Assessment != "review_indicator_context" {
		return errors.New("invalid context assessment")
	}
	for _, m := range r.Matches {
		if len(m.ID) > 256 || m.ID == "" || len(m.Entry) > 2048 || len(m.Name) > 512 || len(m.Description) > 2048 || len(m.Attributes) > 64 || m.Version < 1 || len(m.SourceURL) > 2048 || len(m.License) > 512 || (m.Category != "known" && m.Category != "false_positive") {
			return errors.New("invalid context match")
		}
	}
	return nil
}
