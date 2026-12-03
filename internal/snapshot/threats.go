package snapshot

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ThreatCatalog v1 carries news and source facts, never executable policy or host risk verdicts.
// Optional in manifest v3; an absent catalog means unsupported, not an empty healthy feed.
type ThreatCatalog struct {
	TranslationKey string       `json:"translation_key,omitempty"`
	Version        int          `json:"version"`
	Scope          string       `json:"scope"`
	Items          []ThreatItem `json:"items"`
}

// News fields are optional for older clients. Editorial copy and selectors are data,
// never executable instructions. Missing selectors mean unknown relevance.
type NewsSubject struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type NewsCommand struct {
	Label   string `json:"label"`
	Command string `json:"command"`
}
type NewsImage struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Credit    string `json:"credit"`
	SourceURL string `json:"source_url"`
}
type NewsProduct struct {
	Name     string        `json:"name"`
	Kind     string        `json:"kind"`
	Subjects []NewsSubject `json:"subjects,omitempty"`
}
type ThreatItem struct {
	ContentOrigin string        `json:"content_origin,omitempty"`
	Article       *NewsArticle  `json:"article,omitempty"`
	Products      []NewsProduct `json:"products,omitempty"`

	Image *NewsImage `json:"image,omitempty"`

	Headline     string        `json:"headline,omitempty"`
	Dek          string        `json:"dek,omitempty"`
	Kind         string        `json:"kind,omitempty"`
	Publisher    string        `json:"publisher,omitempty"`
	Published    string        `json:"published,omitempty"`
	Advice       string        `json:"advice,omitempty"`
	Subjects     []NewsSubject `json:"subjects,omitempty"`
	ManualChecks []NewsCommand `json:"manual_checks,omitempty"`

	Source         string   `json:"source"`
	ID             string   `json:"id"`
	Aliases        []string `json:"aliases,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	Modified       string   `json:"modified,omitempty"`
	KnownExploited bool     `json:"known_exploited,omitempty"`
	References     []string `json:"references,omitempty"`
}

var NewsImageName = regexp.MustCompile(`^news-[a-f0-9]{64}\.jpg$`)

func (c *ThreatCatalog) Validate() error {
	if c == nil {
		return nil
	}
	if c.TranslationKey != "" {
		key, err := base64.StdEncoding.DecodeString(c.TranslationKey)
		if err != nil || len(key) != 32 {
			return fmt.Errorf("invalid news translation key")
		}
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > 256<<10 || c.Version != 1 || c.Scope != "critical-and-known-exploited" || len(c.Items) > 200 {
		return fmt.Errorf("unsupported or oversized threat catalog")
	}
	seen := map[string]bool{}
	for _, item := range c.Items {
		if item.ContentOrigin != "" && item.ContentOrigin != "ward_review" {
			return fmt.Errorf("invalid news content origin")
		}
		key := item.Source + "\x00" + item.ID
		if !safeThreatText(item.Source, 128) || !safeThreatText(item.ID, 256) || seen[key] ||
			len(item.Summary) > 1024 || len(item.Severity) > 32 || len(item.Aliases) > 16 || len(item.References) > 3 {
			return fmt.Errorf("invalid threat source identity or bounds")
		}
		if item.Headline != "" {
			if !safeThreatText(item.Headline, 180) || !safeThreatText(item.Dek, 360) || !safeThreatText(item.Publisher, 128) ||
				(item.Kind != "vulnerability" && item.Kind != "attack" && item.Kind != "breach" && item.Kind != "research" && item.Kind != "news") ||
				len(item.Advice) > 1024 || len(item.Subjects) > 32 || len(item.ManualChecks) > 4 || len(item.References) == 0 {
				return fmt.Errorf("invalid news presentation")
			}
			if _, err := time.Parse(time.RFC3339, item.Published); err != nil {
				return fmt.Errorf("invalid news publication time")
			}
		} else if item.ContentOrigin != "" || item.Dek != "" || item.Kind != "" || item.Publisher != "" || item.Published != "" || item.Advice != "" || len(item.Subjects) != 0 || len(item.ManualChecks) != 0 {
			return fmt.Errorf("news fields require a headline")
		}
		if e := ValidateNewsSubjects(item.Subjects); e != nil {
			return e
		}
		if len(item.Products) > 12 {
			return fmt.Errorf("too many news products")
		}
		for _, product := range item.Products {
			if !safeThreatText(product.Name, 128) {
				return fmt.Errorf("invalid news product name")
			}
			switch product.Kind {
			case "application", "os", "package", "service", "platform":
			default:
				return fmt.Errorf("invalid news product kind")
			}
			if e := ValidateNewsSubjects(product.Subjects); e != nil {
				return e
			}
		}

		for _, check := range item.ManualChecks {
			if !safeThreatText(check.Label, 128) || !safeThreatText(check.Command, 512) {
				return fmt.Errorf("invalid manual command")
			}
		}
		if err := item.Article.Validate(); err != nil {
			return err
		}
		if image := item.Image; image != nil {
			u, e := url.Parse(image.SourceURL)
			if !NewsImageName.MatchString(image.Name) || image.Name != "news-"+image.SHA256+".jpg" || !safeThreatText(image.Credit, 128) || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(image.SourceURL) > 2048 {
				return fmt.Errorf("invalid news image")
			}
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

// Product selectors describe local presence only, never vulnerability applicability.
func ValidateNewsSubjects(subjects []NewsSubject) error {
	if len(subjects) > 32 {
		return fmt.Errorf("too many news subjects")
	}
	for _, subject := range subjects {
		if !safeThreatText(subject.Value, 256) {
			return fmt.Errorf("invalid news subject")
		}
		switch subject.Kind {
		case "application_id", "application_prefix", "package", "os", "distribution":
		default:
			return fmt.Errorf("unsupported news subject")
		}
		if subject.Kind == "application_prefix" && (!strings.Contains(subject.Value, ".") || !strings.HasSuffix(subject.Value, ".")) {
			return fmt.Errorf("unbounded application prefix")
		}
	}
	return nil
}
