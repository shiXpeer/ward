package news

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"shixpeer.com/ward/internal/snapshot"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }
func client(body string, status int) *http.Client {
	return &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
}
func TestRSSAndAtomAreBoundedMetadataNotRecipes(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	feed := Feed{ID: "fixture", Publisher: "Fixture", Hosts: []string{"example.test"}, URL: "https://example.test/rss", Categories: map[string]string{"incident": "breach"}}
	for _, body := range []string{
		`<rss><channel><item><title>A clear headline</title><link>https://example.test/story</link><description><![CDATA[<p>A short summary.</p><script>doBadThings()</script>]]></description><pubDate>Tue, 01 Dec 2026 10:00:00 +0000</pubDate><category>Incident</category></item></channel></rss>`,
		`<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>A clear headline</title><link href="https://example.test/story" rel="alternate"/><summary>A short summary.</summary><published>2026-12-01T10:00:00Z</published></entry></feed>`,
	} {
		fixtureFeed := feed
		if strings.HasPrefix(body, "<feed ") {
			fixtureFeed.Categories = nil
		}
		got, e := fetch(context.Background(), client(body, 200), fixtureFeed, now)
		if e != nil || len(got) != 1 {
			t.Fatalf("parse %v: %+v", e, got)
		}
		if got[0].Headline != "A clear headline" || got[0].Dek != "A short summary." || len(got[0].ManualChecks) != 0 || len(got[0].Subjects) != 0 {
			t.Fatalf("unsafe or wrong normalization: %+v", got[0])
		}
		if got[0].Published != "2026-12-01T10:00:00Z" {
			t.Fatal("wrong source date")
		}
	}
	for _, body := range []string{
		`<rss><channel><item><title>bad</title><link>http://example.test/x</link><description>Summary</description><pubDate>Tue, 01 Dec 2026 10:00:00 +0000</pubDate></item></channel></rss>`,
		`<rss><channel><item><title>bad</title><link>https://evil.test/x</link><description>Summary</description><pubDate>Tue, 01 Dec 2026 10:00:00 +0000</pubDate></item></channel></rss>`,
		`<rss><channel><item><title>future</title><link>https://example.test/x</link><description>Summary</description><pubDate>2027-01-01T00:00:00Z</pubDate></item></channel></rss>`,
	} {
		got, e := fetch(context.Background(), client(body, 200), feed, now)
		if e != nil || len(got) != 0 {
			t.Fatal("unsafe/future item retained", got, e)
		}
	}
	for _, body := range []string{`<html>not a feed</html>`, strings.Repeat("x", (2<<20)+1), `<rss>`} {
		if _, e := fetch(context.Background(), client(body, 200), feed, now); e == nil {
			t.Fatal("bad response accepted")
		}
	}
	if _, e := fetch(context.Background(), client("", 500), feed, now); e == nil {
		t.Fatal("HTTP failure accepted")
	}
}
func TestReviewedConfigAndNoCVEDump(t *testing.T) {
	raw, e := os.ReadFile("../../../configs/security-news.json")
	if e != nil {
		t.Fatal(e)
	}
	var c Config
	if e = json.Unmarshal(raw, &c); e != nil {
		t.Fatal(e)
	}
	c.Feeds = nil // Fixtures only; no production requests in tests.
	raw, _ = json.Marshal(c)
	p := filepath.Join(t.TempDir(), "news.json")
	os.WriteFile(p, raw, 0600)
	feed, warnings, e := Load(context.Background(), p, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC))
	if e != nil || len(warnings) != 0 || len(feed.Items) < 6 {
		t.Fatalf("reviewed news invalid: %v", e)
	}
	kinds := map[string]bool{}
	for _, s := range feed.Items {
		kinds[s.Kind] = true
		if s.Headline == "" || s.Dek == "" || len(s.References) == 0 {
			t.Fatal("raw advisory entered news")
		}
	}
	if !kinds["attack"] || !kinds["breach"] || !kinds["vulnerability"] {
		t.Fatal("missing news types")
	}
	c.Stories[0].Headline = ""
	raw, _ = json.Marshal(c)
	os.WriteFile(p, raw, 0600)
	if _, _, e = Load(context.Background(), p, time.Now()); e == nil {
		t.Fatal("raw advisory accepted as reviewed story")
	}
}
func TestNewsValidationDoesNotTrustArticleCommands(t *testing.T) {
	item := snapshot.ThreatItem{Source: "fixture", ID: "story", Headline: "Headline", Dek: "Brief", Publisher: "Fixture", Kind: "attack", Published: "2026-12-01T00:00:00Z", References: []string{"https://example.test/story"}}
	for _, mutate := range []func(*snapshot.ThreatItem){
		func(s *snapshot.ThreatItem) { s.Subjects = []snapshot.NewsSubject{{Kind: "shell", Value: "command"}} },
		func(s *snapshot.ThreatItem) {
			s.Subjects = []snapshot.NewsSubject{{Kind: "application_prefix", Value: "com"}}
		},
		func(s *snapshot.ThreatItem) {
			s.ManualChecks = []snapshot.NewsCommand{{Label: "Bad", Command: "first\nsecond"}}
		},
		func(s *snapshot.ThreatItem) { s.Published = "today" },
		func(s *snapshot.ThreatItem) { s.Kind = "confirmed-compromise" },
	} {
		s := item
		mutate(&s)
		c := snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []snapshot.ThreatItem{s}}
		if c.Validate() == nil {
			t.Fatal("unbounded news contract accepted")
		}
	}
}

func TestCategorySelectionAndTopicLabels(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	body := `<rss><channel><item><title>A vendor wins an award</title><link>https://example.test/award</link><description>Marketing.</description><pubDate>2026-12-01T00:00:00Z</pubDate><category>Awards</category></item><item><title>Attackers breached a service</title><link>https://example.test/incident</link><description>A reported incident.</description><pubDate>2026-12-01T00:00:00Z</pubDate><category>Incident</category></item></channel></rss>`
	feed := Feed{ID: "fixture", Publisher: "Fixture", Hosts: []string{"example.test"}, Categories: map[string]string{"incident": "attack"}, Topics: []Topic{{Kind: "breach", Terms: []string{"breached"}}}}
	items, e := fetch(context.Background(), client(body, 200), feed, now)
	if e != nil || len(items) != 1 || items[0].Kind != "breach" {
		t.Fatalf("marketing must be excluded and publisher topic rules applied: %+v %v", items, e)
	}
	if plain("Summary. The post A long title appeared first on Vendor .", 360) != "Summary." {
		t.Fatal("RSS boilerplate retained")
	}
}

func TestProductsAreEditorialAndUseWordBoundaries(t *testing.T) {
	c := &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []snapshot.ThreatItem{{Source: "fixture", ID: "one", Headline: "Java has a problem"}, {Source: "fixture", ID: "two", Headline: "JavaScript has a problem"}}}
	rules := []ProductRule{{Aliases: []string{"Java"}, Product: snapshot.NewsProduct{Name: "Java runtime", Kind: "platform", Subjects: []snapshot.NewsSubject{{Kind: "package", Value: "openjdk"}}}}}
	if e := tagProducts(c, rules); e != nil {
		t.Fatal(e)
	}
	if len(c.Items[0].Products) != 1 || len(c.Items[1].Products) != 0 {
		t.Fatal("product identity inferred across word boundaries")
	}
	if len(c.Items[0].Subjects) != 0 || len(c.Items[0].Aliases) != 0 {
		t.Fatal("editorial tags changed diagnostic identity/subjects")
	}
	rules[0].Product.Kind = "shell"
	if e := tagProducts(c, rules); e == nil {
		t.Fatal("unsupported product kind accepted")
	}
}

func TestReviewedStoriesDeclareTheirAuthor(t *testing.T) {
	raw, e := os.ReadFile("../../../configs/security-news.json")
	if e != nil {
		t.Fatal(e)
	}
	var c Config
	if e = json.Unmarshal(raw, &c); e != nil {
		t.Fatal(e)
	}
	for _, story := range c.Stories {
		if story.ContentOrigin != "ward_review" {
			t.Fatalf("review passed off as publisher original: %s", story.ID)
		}
	}
	for _, story := range c.Stories {
		if story.ID == "ai-agent-github-campaign-2026-11" && strings.Contains(story.Dek+story.Summary, "Ward") {
			t.Fatal("Ward explanation mixed into source overview")
		}
	}
}
