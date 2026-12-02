package snapshot

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ThreatCatalog v1 carries source facts only, never commands or host risk verdicts.
// Optional in manifest v3; an absent catalog means unsupported, not an empty healthy feed.
type ThreatCatalog struct {
	Version int          `json:"version"`
	Scope   string       `json:"scope"`
	Items   []ThreatItem `json:"items"`
}
type ThreatItem struct {
	Source         string   `json:"source"`
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	Modified       string   `json:"modified,omitempty"`
	KnownExploited bool     `json:"known_exploited,omitempty"`
	References     []string `json:"references,omitempty"`
}

func (c *ThreatCatalog) Validate() error {
	if c == nil {
		return nil
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > 256<<10 || c.Version != 1 || c.Scope != "critical-and-known-exploited" || len(c.Items) > 200 {
		return fmt.Errorf("unsupported or oversized threat catalog")
	}
	seen := map[string]bool{}
	for _, item := range c.Items {
		key := item.Source + "\x00" + item.ID
		if !safeThreatText(item.Source, 128) || !safeThreatText(item.ID, 256) || seen[key] ||
			len(item.Summary) > 1024 || len(item.Severity) > 32 || len(item.Aliases) > 16 || len(item.References) > 3 {
			return fmt.Errorf("invalid threat source identity or bounds")
		}
		seen[key] = true
		if item.Modified != "" {
			if _, err := time.Parse(time.RFC3339, item.Modified); err != nil {
				return fmt.Errorf("invalid threat timestamp")
			}
		}
		for _, alias := range item.Aliases {
			if !safeThreatText(alias, 256) {
				return fmt.Errorf("invalid threat alias")
			}
		}
		for _, ref := range item.References {
			u, err := url.Parse(ref)
			if err != nil || len(ref) > 1024 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return fmt.Errorf("invalid threat reference")
			}
		}
	}
	return nil
}
func safeThreatText(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsAny(s, "\x00\r\n\t")
}
