package news

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/snapshot"
)

var ghsaID = regexp.MustCompile(`^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$`)
var euvdID = regexp.MustCompile(`^EUVD-[0-9]{4}-[0-9]+$`)

func selectedText(f Feed, text string) bool {
	if len(f.RequireTerms) == 0 {
		return true
	}
	text = strings.ToLower(text)
	for _, term := range f.RequireTerms {
		if strings.Contains(text, strings.ToLower(term)) {
			return true
		}
	}
	return false
}

// These are news adapters, not version-range rules or executable diagnostics.
// A recent API window must never be represented as a complete vulnerability DB.
func jsonAdvisories(raw []byte, f Feed, now time.Time, collect ...func(string, []snapshot.NewsBlock)) ([]snapshot.ThreatItem, error) {
	var rows []struct {
		GHSA        string  `json:"ghsa_id"`
		CVE         string  `json:"cve_id"`
		URL         string  `json:"html_url"`
		Summary     string  `json:"summary"`
		Description string  `json:"description"`
		Published   string  `json:"published_at"`
		Withdrawn   *string `json:"withdrawn_at"`
		ID          string  `json:"id"`
		Date        string  `json:"datePublished"`
		Aliases     string  `json:"aliases"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	if rows == nil || len(rows) > 1000 {
		return nil, errors.New("invalid advisory list")
	}
	out := []snapshot.ThreatItem{}
	for _, r := range rows {
		id, title, body, link, date := r.GHSA, r.Summary, r.Description, r.URL, r.Published
		aliases := []string{}
		if f.Type == "euvd" {
			id = r.ID
			if !euvdID.MatchString(id) {
				return nil, errors.New("invalid EUVD identity")
			}
			body = r.Description
			title = body
			date = r.Date
			link = "https://euvd.enisa.europa.eu/vulnerability/" + id
			for _, v := range strings.Fields(r.Aliases) {
				if cveIDs.MatchString(v) && len(aliases) < 16 {
					aliases = append(aliases, v)
				}
			}
		} else {
			if !ghsaID.MatchString(id) {
				return nil, errors.New("invalid GitHub advisory identity")
			}
			if r.Withdrawn != nil && *r.Withdrawn != "" {
				continue
			}
			if cveIDs.MatchString(r.CVE) {
				aliases = append(aliases, r.CVE)
			}
		}
		if netpolicy.URL(link, f.Hosts) != nil {
			continue
		}
		var published time.Time
		for _, layout := range []string{time.RFC3339, "Jan 2, 2006, 3:04:05 PM"} {
			if t, e := time.Parse(layout, date); e == nil {
				published = t
				break
			}
		}
		if published.IsZero() || published.After(now.Add(5*time.Minute)) || published.Before(now.AddDate(0, 0, -90)) {
			continue
		}
		title = plain(title, 180)
		summary := plain(body, 360)
		if title == "" || summary == "" || !selectedText(f, title+" "+summary) {
			continue
		}
		out = append(out, snapshot.ThreatItem{Source: f.ID, ID: id, Aliases: aliases, Headline: title, Dek: summary, Summary: summary, Publisher: f.Publisher, Kind: "vulnerability", Published: published.UTC().Format(time.RFC3339), References: []string{link}})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Published > out[j].Published })
	if len(out) > 20 {
		out = out[:20]
	}
	if len(collect) > 0 {
		for _, s := range out {
			for _, r := range rows {
				if r.GHSA == s.ID || r.ID == s.ID {
					if b := textBlocks(r.Description); blockLength(b) >= 400 {
						collect[0](s.References[0], b)
					}
					break
				}
			}
		}
	}
	return out, nil
}

// Structured catalogs enrich a matching story, never become raw CVE news cards.
// Require the same complete CVE set; a multi-CVE bulletin is not one CVE.
func enrichNewsReferences(items, evidence []snapshot.ThreatItem) {
	refs := map[string][]string{}
	for _, s := range evidence {
		s.Kind = "vulnerability"
		if key := vulnerabilityKey(s); key != "" {
			refs[key] = append(refs[key], s.References...)
		}
	}
	for i := range items {
		s := &items[i]
		if s.Kind != "news" && s.Kind != "vulnerability" {
			continue
		}
		copy := *s
		copy.Kind = "vulnerability"
		key := vulnerabilityKey(copy)
		for _, ref := range refs[key] {
			if len(s.References) >= 3 {
				break
			}
			duplicate := false
			for _, r := range s.References {
				duplicate = duplicate || canonicalArticle(r) == canonicalArticle(ref)
			}
			if !duplicate {
				s.References = append(s.References, ref)
			}
		}
	}
}
