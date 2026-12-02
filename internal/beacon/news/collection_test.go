package news

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shixpeer.com/ward/internal/snapshot"
)

func story(id, title, kind, date string, refs ...string) snapshot.ThreatItem {
	return snapshot.ThreatItem{Source: id, ID: id, Headline: title, Dek: "A summary", Publisher: id, Kind: kind, Published: date, References: refs}
}
func TestDuplicateStoriesPreserveReviewedChecksAndEvidence(t *testing.T) {
	date := "2026-12-01T10:00:00Z"
	core := story("nvd", "Product fixes a serious vulnerability CVE-2026-1234", "vulnerability", date, "https://vendor.test/advisory?utm_source=ward")
	core.ID = "CVE-2026-1234"
	core.Subjects = []snapshot.NewsSubject{{Kind: "package", Value: "fixture"}}
	core.ManualChecks = []snapshot.NewsCommand{{Label: "Read version", Command: "fixture --version"}}
	a := story("news-a", "Different description of CVE-2026-1234 fix", "vulnerability", date, "https://news.test/a")
	b := story("news-b", "Different description of CVE-2026-1234 fix!", "vulnerability", date, "https://news.test/b")
	c := story("news-c", "An attack exploits CVE-2026-1234", "attack", date, "https://news.test/attack")
	other := story("news-d", "Different description of CVE-2026-5678 fix", "vulnerability", date, "https://news.test/d")
	got := deduplicate([]snapshot.ThreatItem{core, a, b, c, other})
	if len(got) != 3 || got[0].Source != "nvd" || len(got[0].References) != 3 || len(got[0].ManualChecks) != 1 || len(got[0].Subjects) != 1 {
		t.Fatalf("wrong merge: %+v", got)
	}
	// The same CVE in a later incident is not a duplicate vulnerability article.
	later := a
	later.Published = "2026-12-25T10:00:00Z"
	later.Source = "later"
	later.ID = "later"
	later.References = []string{"https://news.test/later"}
	if len(deduplicate([]snapshot.ThreatItem{core, later})) != 2 {
		t.Fatal("later follow-up lost")
	}
}
func TestCanonicalURLsAndConservativeHeadlines(t *testing.T) {
	a := "https://www.example.test/story/amp?utm_source=x&fbclid=z&id=1#fragment"
	b := "https://example.test/story?id=1"
	if canonicalArticle(a) != canonicalArticle(b) || canonicalArticle(b) == canonicalArticle("https://example.test/story?id=2") {
		t.Fatal("tracking normalization dropped identity")
	}
	date := "2026-12-01T10:00:00Z"
	x := story("one", "Attackers leak customer data from example service", "breach", date, a)
	y := story("two", "ATTACKERS leak customer data from example service!", "news", date, "https://other.test/x")
	z := story("three", "Attackers leak customer data from another service", "breach", date, "https://other.test/z")
	if len(deduplicate([]snapshot.ThreatItem{x, y, z})) != 2 {
		t.Fatal("headlines merged too broadly or not normalized")
	}
	y.Headline = "Unrelated title"
	y.References = []string{b}
	if len(deduplicate([]snapshot.ThreatItem{x, y})) != 1 {
		t.Fatal("tracking duplicate retained")
	}
}
func TestFeedPoolBoundsOrderAndCancellation(t *testing.T) {
	feeds := make([]Feed, 40)
	for i := range feeds {
		feeds[i].ID = fmt.Sprint(i)
	}
	var active, peak atomic.Int32
	results := loadFeeds(context.Background(), feeds, time.Now(), func(ctx context.Context, f Feed) ([]snapshot.ThreatItem, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(time.Millisecond)
		if f.ID == "4" {
			return nil, errors.New("fixture failure")
		}
		return []snapshot.ThreatItem{{ID: f.ID}}, nil
	})
	if peak.Load() > 8 || peak.Load() < 2 {
		t.Fatalf("concurrency %d", peak.Load())
	}
	for i, r := range results {
		if i == 4 {
			if r.err == nil {
				t.Fatal("failure hidden")
			}
			continue
		}
		if r.items[0].ID != fmt.Sprint(i) {
			t.Fatal("nondeterministic order")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results = loadFeeds(ctx, feeds, time.Now(), func(context.Context, Feed) ([]snapshot.ThreatItem, error) {
		t.Error("request after cancellation")
		return nil, nil
	})
	for _, r := range results {
		if r.err == nil {
			t.Fatal("cancellation hidden")
		}
	}
}
func TestSelectionKeepsReviewedAndPublisherDiversity(t *testing.T) {
	items := []snapshot.ThreatItem{}
	for i := 0; i < 30; i++ {
		s := story(fmt.Sprint(i), "Title", "news", "2026-12-01T00:00:00Z")
		s.Publisher = "noisy"
		items = append(items, s)
	}
	core := story("reviewed", "Reviewed", "vulnerability", "2026-01-01T00:00:00Z")
	quiet := story("quiet", "Quiet", "attack", "2026-11-01T00:00:00Z")
	items = append(items, quiet, core)
	got := selectStories(items, []snapshot.ThreatItem{core}, 10)
	names := []string{}
	for _, s := range got {
		names = append(names, s.Source)
	}
	if len(got) != 10 || !strings.Contains(strings.Join(names, ","), "quiet") || !strings.Contains(strings.Join(names, ","), "reviewed") {
		t.Fatal(names)
	}
}

func TestRDFAtomTermsAndUnsortedFeeds(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	f := Feed{ID: "fixture", Publisher: "Fixture", Hosts: []string{"example.test"}, Categories: map[string]string{"security": "vulnerability"}}
	rdf := `<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:dc="http://purl.org/dc/elements/1.1/"><item><title>A product vulnerability has a fix</title><link>https://example.test/a</link><description>Summary</description><dc:date>2026-12-01T10:00:00Z</dc:date><category>security</category></item></rdf:RDF>`
	got, err := fetch(context.Background(), client(rdf, 200), f, now)
	if err != nil || len(got) != 1 || got[0].Kind != "vulnerability" {
		t.Fatal(got, err)
	}
	atom := `<feed><entry><title>A product vulnerability has a fix</title><link href="https://example.test/a"/><content>Summary from content</content><updated>2026-12-01T10:00:00Z</updated><category term="security"/></entry></feed>`
	got, err = fetch(context.Background(), client(atom, 200), f, now)
	if err != nil || len(got) != 1 || got[0].Dek != "Summary from content" {
		t.Fatal(got, err)
	}
	f.Categories = nil
	var body strings.Builder
	body.WriteString(`<rss><channel>`)
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&body, `<item><title>Story %d</title><link>https://example.test/%d</link><description>Summary</description><pubDate>2026-11-%02dT10:00:00Z</pubDate></item>`, i, i, i+1)
	}
	body.WriteString(`</channel></rss>`)
	got, err = fetch(context.Background(), client(body.String(), 200), f, now)
	if err != nil || len(got) != 20 || got[0].Headline != "Story 29" {
		t.Fatal(got, err)
	}
}

func TestExpandedConfigurationValidatesWithoutUpstreamRequests(t *testing.T) {
	raw, err := os.ReadFile("../../../configs/security-news.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Feeds) <= 8 || len(c.Feeds) > 256 {
		t.Fatalf("configured feed count %d", len(c.Feeds))
	}
	file := filepath.Join(t.TempDir(), "news.json")
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, warnings, err := Load(ctx, file, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatalf("expanded config: %v warnings=%d", err, len(warnings))
	}
	c.Feeds[1].ID = c.Feeds[0].ID
	raw, _ = json.Marshal(c)
	os.WriteFile(file, raw, 0600)
	if _, _, err = Load(ctx, file, time.Now()); err == nil {
		t.Fatal("duplicate feed identity accepted")
	}
}

func TestSharedAdvisoryIndexIsNotStoryIdentity(t *testing.T) {
	date := "2026-12-01T10:00:00Z"
	a := story("a", "A library vulnerability receives a security fix", "vulnerability", date, "https://vendor.test/security/security-announcements/")
	b := story("b", "A certificate authority was breached recently", "breach", date, "https://vendor.test/security/security-announcements/")
	c := story("c", "Another different library flaw was reported", "vulnerability", date, "https://vendor.test/security/security-announcements/")
	if len(deduplicate([]snapshot.ThreatItem{a, b, c})) != 3 {
		t.Fatal("shared index merged unrelated stories")
	}
}

func TestPublisherDateVariants(t *testing.T) {
	now := time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)
	f := Feed{ID: "fixture", Publisher: "Fixture", Hosts: []string{"example.test"}}
	for _, date := range []string{"Wed, 02 Dec 26 12:00:00 +0000", "Wed, 02 Dec 2026 12:00:00 Z", "Wed, 02 Dec 2026 12:00:00"} {
		raw := `<rss><channel><item><title>A clear security story</title><link>https://example.test/a</link><description>Summary</description><pubDate>` + date + `</pubDate></item></channel></rss>`
		items, err := fetch(context.Background(), client(raw, 200), f, now)
		if err != nil || len(items) != 1 || items[0].Published != "2026-12-02T12:00:00Z" {
			t.Fatal(date, items, err)
		}
	}
}
