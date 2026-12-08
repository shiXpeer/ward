package news

import (
	"net/url"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"

	"shixpeer.com/ward/internal/snapshot"
)

func canonicalArticle(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	u.Fragment = ""
	u.Scheme = "https"
	u.Host = strings.TrimPrefix(strings.ToLower(u.Host), "www.")
	u.Host = strings.TrimSuffix(u.Host, ":443")
	if u.Host == "cert.ssi.gouv.fr" {
		u.Host = "cert.cyber.gouv.fr"
	}
	q := u.Query()
	for k := range q {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "utm_") || lower == "fbclid" || lower == "gclid" || lower == "msclkid" || lower == "mc_cid" || lower == "mc_eid" || lower == "igshid" || lower == "amp" || (lower == "output" && q.Get(k) == "amp") {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	u.Path = strings.TrimSuffix(u.Path, "/")
	if strings.HasSuffix(u.Path, "/amp") {
		u.Path = strings.TrimSuffix(u.Path, "/amp")
	}
	return u.String()
}

// A shared advisory index is a source, not a unique story identity.
func articleKey(raw string) string {
	key := canonicalArticle(raw)
	u, err := url.Parse(key)
	if err != nil {
		return ""
	}
	if u.RawQuery == "" {
		switch strings.ToLower(path.Base(u.Path)) {
		case ".", "/", "security", "security-announcements", "security-advisories", "advisories", "news", "blog", "feed", "rss", "index", "index.html", "index.php":
			return ""
		}
	}
	return key
}
func compatibleStories(a, b snapshot.ThreatItem) bool {
	if a.Kind != b.Kind && a.Kind != "news" && b.Kind != "news" {
		return false
	}
	x, y := vulnerabilityKey(a), vulnerabilityKey(b)
	return x == "" || y == "" || x == y
}

func normalizedHeadline(title string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(title), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }), " ")
}
func vulnerabilityKey(s snapshot.ThreatItem) string {
	if s.Kind != "vulnerability" {
		return ""
	}
	seen := map[string]bool{}
	for _, text := range append([]string{s.ID, s.Headline}, s.Aliases...) {
		for _, id := range cveIDs.FindAllString(strings.ToUpper(text), -1) {
			seen[id] = true
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}
func nearby(a, b snapshot.ThreatItem) bool {
	x, e1 := time.Parse(time.RFC3339, a.Published)
	y, e2 := time.Parse(time.RFC3339, b.Published)
	return e1 == nil && e2 == nil && x.Sub(y).Abs() <= 14*24*time.Hour
}

// Union identities before truncating references, so duplicate URLs cannot return
// merely because their link was beyond the public three-reference limit. Reviewed
// stories come first and retain their identity, recipes and applicability selectors.
func deduplicate(items []snapshot.ThreatItem) []snapshot.ThreatItem {
	parent := make([]int, len(items))
	for i := range parent {
		parent[i] = i
	}
	var root func(int) int
	root = func(i int) int {
		if parent[i] != i {
			parent[i] = root(parent[i])
		}
		return parent[i]
	}
	union := func(a, b int) {
		a = root(a)
		b = root(b)
		if a < b {
			parent[b] = a
		} else {
			parent[a] = b
		}
	}
	urls := map[string][]int{}
	titles := map[string][]int{}
	vulnerabilities := map[string][]int{}
	for i, s := range items {
		identity := "id:" + s.Source + "\x00" + s.ID
		for _, j := range urls[identity] {
			union(i, j)
		}
		urls[identity] = append(urls[identity], i)
		for _, ref := range s.References {
			key := articleKey(ref)
			if key == "" {
				continue
			}
			key = "url:" + key
			for _, j := range urls[key] {
				if compatibleStories(s, items[j]) {
					union(i, j)
				}
			}
			urls[key] = append(urls[key], i)
		}
		title := normalizedHeadline(s.Headline)
		if len(strings.Fields(title)) >= 5 {
			for _, j := range titles[title] {
				if nearby(s, items[j]) && (vulnerabilityKey(s) == "" || vulnerabilityKey(items[j]) == "" || vulnerabilityKey(s) == vulnerabilityKey(items[j])) {
					union(i, j)
				}
			}
			titles[title] = append(titles[title], i)
		}
		if key := vulnerabilityKey(s); key != "" {
			for _, j := range vulnerabilities[key] {
				if nearby(s, items[j]) {
					union(i, j)
				}
			}
			vulnerabilities[key] = append(vulnerabilities[key], i)
		}
	}
	out := make([]snapshot.ThreatItem, 0, len(items))
	indices := map[int]int{}
	for i, s := range items {
		r := root(i)
		if index, ok := indices[r]; ok {
			target := &out[index]
			known := map[string]bool{}
			for _, ref := range target.References {
				known[canonicalArticle(ref)] = true
			}
			for _, ref := range s.References {
				if !known[canonicalArticle(ref)] && len(target.References) < 3 {
					target.References = append(target.References, ref)
					known[canonicalArticle(ref)] = true
				}
			}
			// Feed text cannot confer commands, selectors, verified exploitation or risk.
		} else {
			indices[r] = len(out)
			out = append(out, s)
		}
	}
	return out
}
