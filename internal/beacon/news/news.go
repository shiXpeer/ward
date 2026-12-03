// Package news prepares bounded news metadata on Beacon. No device inventory is
// sent upstream. Feed text is never converted into diagnostic recipes.
package news

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/snapshot"
)

type ProductRule struct {
	Aliases []string             `json:"aliases"`
	Product snapshot.NewsProduct `json:"product"`
}
type Config struct {
	TranslationKey string        `json:"translation_key,omitempty"`
	Products       []ProductRule `json:"products,omitempty"`

	Version    int                   `json:"version"`
	Stories    []snapshot.ThreatItem `json:"stories"`
	ImageHosts []string              `json:"image_hosts,omitempty"`
	Feeds      []Feed                `json:"feeds,omitempty"`
}
type Feed struct {
	EnrichmentOnly   bool     `json:"enrichment_only,omitempty"`
	UpgradeHTTPLinks bool     `json:"upgrade_http_links,omitempty"`
	Type             string   `json:"type,omitempty"`
	MaxBytes         int64    `json:"max_bytes,omitempty"`
	RequireTerms     []string `json:"require_terms,omitempty"`
	ID               string   `json:"id"`
	Publisher        string   `json:"publisher"`
	URL              string   `json:"url"`
	Hosts            []string `json:"hosts"`
	// Only publisher supplied category tags classify automatic news; no guessed CVE or product joins.
	Categories map[string]string `json:"categories,omitempty"`
	Topics     []Topic           `json:"topics,omitempty"`
}
type Topic struct {
	Kind  string   `json:"kind"`
	Terms []string `json:"terms"`
}

// Load returns a reviewed core plus current RSS/Atom headlines. Failed sources
// are reported separately; they cannot cancel a valid core or become empty success.
func Load(ctx context.Context, file string, now time.Time, imageDirs ...string) (*snapshot.ThreatCatalog, []string, error) {
	if file == "" {
		return nil, nil, nil
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, (256<<10)+1))
	if e != nil || len(raw) > 256<<10 {
		return nil, nil, errors.New("news configuration too large")
	}
	var c Config
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return nil, nil, e
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, nil, errors.New("trailing news configuration")
	}
	if c.Version != 1 || len(c.Feeds) > 256 || len(c.Stories) > 100 {
		return nil, nil, errors.New("unsupported news configuration")
	}
	out := &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: c.Stories, TranslationKey: c.TranslationKey}
	if e = out.Validate(); e != nil {
		return nil, nil, e
	}
	for _, s := range c.Stories {
		if s.Headline == "" {
			return nil, nil, errors.New("reviewed story requires headline")
		}
		if t, _ := time.Parse(time.RFC3339, s.Published); t.After(now.Add(5 * time.Minute)) {
			return nil, nil, errors.New("future news publication")
		}
	}
	warnings := []string{}
	feedIDs := map[string]bool{}
	for _, feed := range c.Feeds {
		if (feed.Type != "" && feed.Type != "rss" && feed.Type != "github-advisories" && feed.Type != "euvd") || feed.MaxBytes < 0 || feed.MaxBytes > 16<<20 || len(feed.RequireTerms) > 24 {
			return nil, nil, errors.New("unsupported news adapter/limits")
		}
		for _, term := range feed.RequireTerms {
			if strings.TrimSpace(term) == "" || len(term) > 80 {
				return nil, nil, errors.New("invalid news selection term")
			}
		}
		if feed.ID == "" || feedIDs[feed.ID] || len(feed.ID) > 128 || len(feed.Publisher) > 128 || len(feed.Hosts) == 0 || len(feed.Hosts) > 8 || netpolicy.URL(feed.URL, feed.Hosts) != nil {
			return nil, nil, errors.New("invalid news feed destination/identity")
		}
		feedIDs[feed.ID] = true
		if len(feed.Topics) > 8 {
			return nil, nil, errors.New("too many news topic rules")
		}
		for _, topic := range feed.Topics {
			if topic.Kind != "attack" && topic.Kind != "breach" && topic.Kind != "vulnerability" && topic.Kind != "research" {
				return nil, nil, errors.New("invalid news topic")
			}
			if len(topic.Terms) == 0 || len(topic.Terms) > 16 {
				return nil, nil, errors.New("invalid news topic terms")
			}
			for _, term := range topic.Terms {
				if strings.TrimSpace(term) == "" || len(term) > 80 {
					return nil, nil, errors.New("invalid news topic term")
				}
			}
		}
		for _, kind := range feed.Categories {
			if kind != "attack" && kind != "breach" && kind != "vulnerability" && kind != "research" {
				return nil, nil, errors.New("invalid feed category")
			}
		}
	}
	rssBodies := map[string][]snapshot.NewsBlock{}
	var rssMu sync.Mutex
	results := loadFeeds(ctx, c.Feeds, now, func(ctx context.Context, feed Feed) ([]snapshot.ThreatItem, error) {
		client, err := netpolicy.Client("", feed.Hosts)
		if err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()
		client.Timeout = 15 * time.Second
		cacheDir := ""
		if len(imageDirs) > 0 {
			cacheDir = imageDirs[0]
		}
		return fetchCached(ctx, client, feed, now, cacheDir, func(page string, body []snapshot.NewsBlock) {
			rssMu.Lock()
			defer rssMu.Unlock()
			key := canonicalArticle(page)
			if blockLength(body) > blockLength(rssBodies[key]) {
				rssBodies[key] = body
			}
		})
	})
	if len(imageDirs) > 0 && imageDirs[0] != "" {
		pruneFeedCache(imageDirs[0], c.Feeds)
	}
	if err := ctx.Err(); err != nil {
		return nil, warnings, err
	}
	available := 0
	for _, result := range results {
		if result.err == nil {
			available++
		}
	}
	if len(results) > 0 && available == 0 {
		return nil, warnings, errors.New("all configured news feeds are unavailable")
	}
	enrichment := []snapshot.ThreatItem{}
	for i, result := range results {
		if result.err != nil {
			warnings = append(warnings, c.Feeds[i].ID+": source unavailable; no new articles imported")
			continue
		}
		if len(result.items) == 0 {
			warnings = append(warnings, c.Feeds[i].ID+": no recent eligible stories")
		}
		if c.Feeds[i].EnrichmentOnly {
			enrichment = append(enrichment, result.items...)
		} else {
			out.Items = append(out.Items, result.items...)
		}
	}
	enrichNewsReferences(out.Items, enrichment)
	collected := len(out.Items)
	out.Items = deduplicate(out.Items)
	merged := collected - len(out.Items)
	sort.SliceStable(out.Items, func(i, j int) bool { return out.Items[i].Published > out.Items[j].Published })
	out.Items = selectStories(out.Items, c.Stories, 100)
	if e := tagProducts(out, c.Products); e != nil {
		return nil, nil, e
	}
	if len(imageDirs) > 0 && imageDirs[0] != "" {
		if len(c.ImageHosts) > 24 {
			return nil, nil, errors.New("too many news image hosts")
		}
		previews := enrichArticles(ctx, imageDirs[0], out, c, rssBodies, fetchArticle)
		enrichImages(ctx, imageDirs[0], out, c.ImageHosts, previews)
	}
	// Respect the existing signed v1 payload limit, including optional images/tags.
	for len(out.Items) > 0 {
		raw, _ := json.Marshal(out)
		if len(raw) <= 256<<10 {
			break
		}
		out.Items = out.Items[:len(out.Items)-1]
	}
	log.Printf("news feeds=%d collected=%d duplicates_merged=%d selected=%d", len(c.Feeds), collected, merged, len(out.Items))
	return out, warnings, out.Validate()
}

type feedCategory struct {
	Text string `xml:",chardata"`
	Term string `xml:"term,attr"`
}

type feedEntry struct {
	Title string `xml:"title"`
	Links []struct {
		Text string `xml:",chardata"`
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
	} `xml:"link"`
	Description feedMarkup     `xml:"description"`
	Summary     feedMarkup     `xml:"summary"`
	Date        string         `xml:"pubDate"`
	RDFDate     string         `xml:"date"`
	Published   string         `xml:"published"`
	Updated     string         `xml:"updated"`
	Categories  []feedCategory `xml:"category"`
	Content     feedMarkup     `xml:"content"`
	Encoded     feedMarkup     `xml:"encoded"`
}
type feedMarkup string

func (s *feedMarkup) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if start.Name.Local == "content" && start.Name.Space != "" && start.Name.Space != "http://www.w3.org/2005/Atom" {
		return d.Skip()
	}
	var value struct {
		Inner string `xml:",innerxml"`
	}
	if err := d.DecodeElement(&value, &start); err != nil {
		return err
	}
	*s = feedMarkup(html.UnescapeString(strings.ReplaceAll(strings.ReplaceAll(value.Inner, "<![CDATA[", ""), "]]>", "")))
	return nil
}

func fetch(ctx context.Context, client *http.Client, f Feed, now time.Time, collectBody ...func(string, []snapshot.NewsBlock)) ([]snapshot.ThreatItem, error) {
	return fetchCached(ctx, client, f, now, "", collectBody...)
}
func fetchCached(ctx context.Context, client *http.Client, f Feed, now time.Time, cacheDir string, collectBody ...func(string, []snapshot.NewsBlock)) ([]snapshot.ThreatItem, error) {
	raw, e := feedPayload(ctx, client, f, cacheDir)
	if e != nil {
		return nil, e
	}
	if f.Type == "github-advisories" || f.Type == "euvd" {
		return jsonAdvisories(raw, f, now, collectBody...)
	}
	return parseXMLFeed(raw, f, now, collectBody...)
}
func downloadFeed(ctx context.Context, client *http.Client, f Feed) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("User-Agent", "Ward-News/1.0 (+https://ward.shixpeer.com)")
	req.Header.Set("Accept", "application/json,application/rss+xml,application/atom+xml,text/xml;q=0.9")
	res, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("news HTTP status %d", res.StatusCode)
	}
	limit := f.MaxBytes
	if limit == 0 {
		limit = 2 << 20
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("news response exceeds limit")
	}
	return raw, nil
}
func parseXMLFeed(raw []byte, f Feed, now time.Time, collectBody ...func(string, []snapshot.NewsBlock)) ([]snapshot.ThreatItem, error) {
	var doc struct {
		XMLName xml.Name
		Channel struct {
			Items []feedEntry `xml:"item"`
		} `xml:"channel"`
		Entries []feedEntry `xml:"entry"`
		Items   []feedEntry `xml:"item"`
	}
	if e := xml.Unmarshal(raw, &doc); e != nil {
		return nil, e
	}
	if doc.XMLName.Local != "rss" && doc.XMLName.Local != "feed" && doc.XMLName.Local != "RDF" {
		return nil, errors.New("unsupported feed document")
	}
	entries := append(append(doc.Channel.Items, doc.Entries...), doc.Items...)
	out := []snapshot.ThreatItem{}
	fullBodies := map[string][]snapshot.NewsBlock{}
	for _, entry := range entries {

		link := ""
		for _, l := range entry.Links {
			if l.Rel == "alternate" || l.Rel == "" {
				link = l.Href
				if link == "" {
					link = strings.TrimSpace(l.Text)
				}
				break
			}
		}
		if f.UpgradeHTTPLinks {
			if u, e := url.Parse(link); e == nil && u.Scheme == "http" {
				u.Scheme = "https"
				link = u.String()
			}
		}
		if netpolicy.URL(link, f.Hosts) != nil {
			continue
		}
		var date time.Time
		for _, value := range []string{entry.Date, entry.Published, entry.Updated, entry.RDFDate} {
			for _, layout := range []string{time.RFC3339, time.RFC1123Z, time.RFC1123, time.RFC822Z, time.RFC822, "2006-01-02", "2006-01-02 15:04:05.0", "Jan 02, 2006 15:04:05-0700", "Mon, 02 Jan 06 15:04:05 -0700", "Mon, 02 Jan 2006 15:04:05 Z", "Mon, 02 Jan 2006 15:04:05"} {
				if t, e := time.Parse(layout, strings.TrimSpace(value)); e == nil {
					date = t
					break
				}
			}
			if !date.IsZero() {
				break
			}
		}
		if date.IsZero() || date.After(now.Add(5*time.Minute)) || date.Before(now.AddDate(0, 0, -90)) {
			continue
		}
		title := plain(entry.Title, 180)
		summary := string(entry.Description)
		if summary == "" {
			summary = string(entry.Summary)
		}
		if summary == "" {
			summary = string(entry.Content)
		}
		if summary == "" {
			summary = string(entry.Encoded)
		}
		summary = plain(summary, 360)
		if title == "" {
			continue
		}
		if summary == "" {
			summary = "Read the publisher’s report for details."
		}
		if !selectedText(f, title+" "+summary) {
			continue
		}
		// Feed snippets are attribution, not rewritten claims or a full article mirror.
		kind := "news"
		matchedCategory := len(f.Categories) == 0
		for _, category := range entry.Categories {
			value := category.Text
			if value == "" {
				value = category.Term
			}
			if mapped := f.Categories[strings.ToLower(strings.TrimSpace(value))]; mapped != "" {
				kind = mapped
				matchedCategory = true
				break
			}
		}
		if !matchedCategory {
			continue
		}
	topicLoop:
		for _, topic := range f.Topics {
			for _, term := range topic.Terms {
				if strings.Contains(strings.ToLower(title), strings.ToLower(term)) {
					kind = topic.Kind
					break topicLoop
				}
			}
		}
		digest := sha256.Sum256([]byte(link))
		id := hex.EncodeToString(digest[:16])
		aliases := []string{}
		for _, id := range cveIDs.FindAllString(title+" "+summary, -1) {
			if !strings.Contains(strings.Join(aliases, " "), id) && len(aliases) < 16 {
				aliases = append(aliases, id)
			}
		}
		if len(collectBody) > 0 {
			full := string(entry.Content)
			if full == "" {
				full = string(entry.Encoded)
			}
			if full == "" && len(entry.Description) > 2000 {
				full = string(entry.Description)
			}
			if len(full) > 400 {
				body := textBlocks(full)
				if blockLength(body) >= 400 {
					fullBodies[id] = body
				}
			}
		}
		out = append(out, snapshot.ThreatItem{Aliases: aliases, Source: f.ID, ID: id, Headline: title, Dek: summary, Summary: summary, Publisher: f.Publisher, Kind: kind, Published: date.UTC().Format(time.RFC3339), References: []string{link}})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Published > out[j].Published })
	if len(out) > 20 {
		out = out[:20]
	}
	if len(collectBody) > 0 {
		for _, item := range out {
			if body := fullBodies[item.ID]; len(body) > 0 {
				collectBody[0](item.References[0], body)
			}
		}
	}
	return out, nil
}

var cveIDs = regexp.MustCompile(`\bCVE-[0-9]{4}-[0-9]{4,}\b`)
var tags = regexp.MustCompile(`<[^>]*>`)
var blocks = regexp.MustCompile(`(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>`)

func plain(s string, max int) string {
	s = html.UnescapeString(tags.ReplaceAllString(blocks.ReplaceAllString(s, " "), " "))
	s = strings.Join(strings.Fields(s), " ")
	if n := strings.Index(s, " The post "); n >= 0 && strings.Contains(s[n:], " appeared first on ") {
		s = s[:n]
	}
	s = strings.TrimSpace(strings.TrimSuffix(s, "[...]"))
	if len(s) <= max {
		return s
	}
	s = s[:max-3]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	if n := strings.LastIndexByte(s, ' '); n > max/2 {
		s = s[:n]
	}
	return s + "…"
}

// Named products are editorial metadata. No tag changes scan rules or risk verdicts.
func tagProducts(c *snapshot.ThreatCatalog, rules []ProductRule) error {
	if len(rules) > 256 {
		return errors.New("too many news product rules")
	}
	for _, rule := range rules {
		if len(rule.Aliases) == 0 || len(rule.Aliases) > 16 {
			return errors.New("invalid news product aliases")
		}
		probe := &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []snapshot.ThreatItem{{Source: "fixture", ID: "product", Products: []snapshot.NewsProduct{rule.Product}}}}
		if e := probe.Validate(); e != nil {
			return e
		}
		expressions := []string{}
		for _, alias := range rule.Aliases {
			if strings.TrimSpace(alias) == "" || len(alias) > 128 {
				return errors.New("invalid news product alias")
			}
			expressions = append(expressions, regexp.QuoteMeta(alias))
		}
		pattern, e := regexp.Compile(`(?i)(^|[^\p{L}\p{N}_])(?:` + strings.Join(expressions, "|") + `)($|[^\p{L}\p{N}_])`)
		if e != nil {
			return e
		}
		for i := range c.Items {
			item := &c.Items[i]
			if !pattern.MatchString(item.Headline + " " + item.Dek) {
				continue
			}
			exists := false
			for _, p := range item.Products {
				exists = exists || p.Name == rule.Product.Name
			}
			if !exists && len(item.Products) < 12 {
				item.Products = append(item.Products, rule.Product)
			}
		}
	}
	return nil
}
