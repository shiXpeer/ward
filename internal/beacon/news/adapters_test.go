package news

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"shixpeer.com/ward/internal/snapshot"
)

func TestJSONNewsAdaptersPreserveAliasesAndRejectUnsafeRecords(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := Feed{ID: "fixture", Publisher: "Fixture", Type: "github-advisories", Hosts: []string{"example.test"}}
	records := []map[string]any{
		{"ghsa_id": "GHSA-1234-abcd-5678", "cve_id": "CVE-2026-1234", "summary": "Package security fix", "description": strings.Repeat("Verified description. ", 30), "html_url": "https://example.test/a", "published_at": "2026-12-01T10:00:00Z"},
		{"ghsa_id": "GHSA-1234-abcd-5679", "summary": "Withdrawn", "html_url": "https://example.test/b", "published_at": "2026-12-01T10:00:00Z", "withdrawn_at": "2026-12-02T00:00:00Z"},
		{"ghsa_id": "GHSA-1234-abcd-5680", "summary": "Untrusted URL", "description": "Description", "html_url": "https://elsewhere.test/redirect", "published_at": "2026-12-01T10:00:00Z"},
	}
	raw, _ := json.Marshal(records)
	bodies := 0
	items, e := jsonAdvisories(raw, f, now, func(string, []snapshot.NewsBlock) { bodies++ })
	if e != nil || len(items) != 1 || bodies != 1 || len(items[0].Aliases) != 1 || items[0].Aliases[0] != "CVE-2026-1234" || len(items[0].ManualChecks) != 0 || len(items[0].Subjects) != 0 {
		t.Fatal(e, items, bodies)
	}
	for _, bad := range []string{`{}`, `null`, `[{"ghsa_id":"bad"}]`, `[] garbage`} {
		if _, e := jsonAdvisories([]byte(bad), f, now); e == nil {
			t.Fatal("accepted invalid list", bad)
		}
	}
	f.Type = "euvd"
	f.Hosts = []string{"euvd.enisa.europa.eu"}
	items, e = jsonAdvisories([]byte(`[{"id":"EUVD-2026-12345","description":"A verified report","datePublished":"Dec 2, 2026, 10:43:22 AM","aliases":"CVE-2026-1234\nGHSA-1234-abcd-5678"}]`), f, now)
	if e != nil || len(items) != 1 || items[0].Aliases[0] != "CVE-2026-1234" {
		t.Fatal(e, items)
	}
}
func TestFeedCacheSharesRequestsAndReportsFailures(t *testing.T) {
	var calls atomic.Int32
	c := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("[]")), Header: make(http.Header)}, nil
	})}
	dir := t.TempDir()
	f := Feed{URL: "https://example.test/advisories", Type: "github-advisories"}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, e := feedPayload(context.Background(), c, f, dir)
			if e != nil || string(b) != "[]" {
				t.Error(e, string(b))
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("duplicate upstream requests", calls.Load())
	}
	f.URL = "https://example.test/failed"
	c = client("blocked", 429)
	for i := 0; i < 2; i++ {
		if _, e := feedPayload(context.Background(), c, f, dir); e == nil {
			t.Fatal("failure became empty success")
		}
	}
	f.URL = "https://example.test/large"
	f.MaxBytes = 8
	if _, e := feedPayload(context.Background(), client("123456789", 200), f, dir); e == nil {
		t.Fatal("oversized feed accepted")
	}
}
func TestSelectionDoesNotPublishEveryProductRelease(t *testing.T) {
	f := Feed{RequireTerms: []string{"security", "CVE-"}}
	if selectedText(f, "A new color theme") || !selectedText(f, "CVE-2026-1234 fixed") || !selectedText(f, "SECURITY release") {
		t.Fatal("selection changed")
	}
}

func TestAtomXHTMLTitleOnlyAndExplicitHTTPSUpgrade(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f := Feed{ID: "fixture", Publisher: "Fixture", URL: "https://example.test/feed", Hosts: []string{"example.test"}}
	body := `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Security fix</title><link href="https://example.test/a"/><published>2026-12-01T10:00:00Z</published><content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml"><p>A security fix with <b>important details</b>.</p></div></content></entry></feed>`
	items, e := fetch(context.Background(), client(body, 200), f, now)
	if e != nil || len(items) != 1 || !strings.Contains(items[0].Dek, "important details") {
		t.Fatal(e, items)
	}
	body = `<rss><channel><item><title>A security release</title><link>http://example.test/a</link><pubDate>Tue, 01 Dec 2026 10:00:00 +0000</pubDate></item></channel></rss>`
	items, e = fetch(context.Background(), client(body, 200), f, now)
	if e != nil || len(items) != 0 {
		t.Fatal("HTTP accepted without opt-in", e, items)
	}
	f.UpgradeHTTPLinks = true
	items, e = fetch(context.Background(), client(body, 200), f, now)
	if e != nil || len(items) != 1 || items[0].References[0] != "https://example.test/a" {
		t.Fatal(e, items)
	}
	body = strings.ReplaceAll(body, "example.test/a", "evil.test/a")
	if items, e = fetch(context.Background(), client(body, 200), f, now); e != nil || len(items) != 0 {
		t.Fatal("HTTPS upgrade bypassed allowlist", e, items)
	}
}

func TestStructuredEvidenceEnrichesOnlyAnExactCVEStory(t *testing.T) {
	evidence := []snapshot.ThreatItem{{ID: "CVE-2026-1234", Kind: "vulnerability", References: []string{"https://example.test/evidence"}}}
	stories := []snapshot.ThreatItem{{ID: "story", Kind: "news", Aliases: []string{"CVE-2026-1234"}, References: []string{"https://example.test/story"}}, {ID: "multi", Kind: "vulnerability", Aliases: []string{"CVE-2026-1234", "CVE-2026-2345"}, References: []string{"https://example.test/multi"}}, {ID: "campaign", Kind: "attack", Aliases: []string{"CVE-2026-1234"}, References: []string{"https://example.test/attack"}}}
	enrichNewsReferences(stories, evidence)
	if len(stories) != 3 || len(stories[0].References) != 2 || len(stories[1].References) != 1 || len(stories[2].References) != 1 {
		t.Fatal(stories)
	}
}
