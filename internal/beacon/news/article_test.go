package news

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"shixpeer.com/ward/internal/snapshot"
)

func fixtureHTML() string {
	return `<html><head><meta property="og:image" content="/cover.jpg"></head><body><nav><p>Navigation must never appear in the article.</p></nav><div class="articleBody"><h2>What happened</h2><p>` + strings.Repeat("Verified source facts and useful explanation. ", 12) + `</p><aside><p>Do not include this advertisement and sidebar.</p></aside><p>A second useful paragraph explains the effect and the recommended next step.</p><script>doNotExecuteThis()</script><div class="related-stories"><p>Do not include related headlines or promotional text.</p></div></div></body></html>`
}
func TestUniversalArticleExtractionAndInertText(t *testing.T) {
	blocks := articleBlocks([]byte(fixtureHTML()))
	if len(blocks) != 3 || blocks[0].Kind != "heading" || blockLength(blocks) < 400 {
		t.Fatal(blocks)
	}
	for _, block := range blocks {
		if strings.Contains(block.Text, "Do not include") || strings.Contains(block.Text, "Navigation") || strings.Contains(block.Text, "doNotExecute") || strings.Contains(block.Text, "<") {
			t.Fatal("boilerplate/HTML retained", block)
		}
	}
	body := strings.Repeat("Research facts, not executable instructions. ", 20)
	ld, _ := json.Marshal(map[string]any{"@context": "https://schema.org", "@graph": []any{map[string]any{"@type": "NewsArticle", "articleBody": body}}})
	extracted := articleBlocks([]byte(`<html><script type="application/ld+json">` + string(ld) + `</script><nav><p>Noise</p></nav></html>`))
	if blockLength(extracted) < 400 || extracted[0].Text != strings.TrimSpace(body) {
		t.Fatal("JSON-LD not extracted", extracted)
	}
	if got := articleBlocks([]byte(`<html><nav><p>` + body + `</p></nav><main><p>Enable JavaScript</p></main></html>`)); len(got) != 0 {
		t.Fatal("challenge accepted", got)
	}
	long := articleBlocks([]byte(`<article><p>` + strings.Repeat("word ", 20000) + `</p></article>`))
	d := snapshot.NewsArticleDocument{Version: 1, SourceURL: "https://example.test/a", Blocks: long}
	if d.Validate() != nil || blockLength(long) > 48<<10 || len(long) > 96 {
		t.Fatal("unbounded article")
	}
}
func TestArticleCandidatesInsidePromotionsAreExcluded(t *testing.T) {
	facts := strings.Repeat("Verified reporting and explanation. ", 20)
	promo := strings.Repeat("Sponsored webinar promotion. ", 50)
	got := articleBlocks([]byte(`<article><div class="article-body"><p>` + facts + `</p><div class="article-callout"><div class="article-body"><p>` + promo + `</p></div></div></div></article>`))
	if blockLength(got) < 400 || strings.Contains(got[0].Text, "Sponsored") || len(got) != 1 {
		t.Fatal("promotion selected or included", got)
	}
}
func TestArticleCacheFetchesOnceAcrossPublishersAndWorkers(t *testing.T) {
	dir := t.TempDir()
	config := Config{Feeds: []Feed{{ID: "fixture", Hosts: []string{"example.test"}}}}
	makeFeed := func() *snapshot.ThreatCatalog {
		return &snapshot.ThreatCatalog{Items: []snapshot.ThreatItem{{Source: "fixture", ID: "a", Summary: "Brief", Dek: "Brief", References: []string{"https://example.test/a"}}, {Source: "fixture", ID: "b", Summary: "Brief", Dek: "Brief", References: []string{"https://example.test/a?utm_source=other"}}}}
	}
	var calls atomic.Int32
	get := func(_ context.Context, page string, hosts []string) ([]byte, error) {
		calls.Add(1)
		return []byte(fixtureHTML()), nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			feed := makeFeed()
			previews := enrichArticles(context.Background(), dir, feed, config, nil, get)
			if feed.Items[0].Article == nil || feed.Items[1].Article == nil || len(previews) != 1 {
				t.Error("missing cached body", feed.Items, previews)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("publisher page refetched", calls.Load())
	}
	feed := makeFeed()
	enrichArticles(context.Background(), dir, feed, config, nil, get)
	a := feed.Items[0].Article
	raw, err := os.ReadFile(filepath.Join(dir, a.Name))
	if err != nil || snapshot.Digest(raw) != a.SHA256 || len(raw) != a.Bytes {
		t.Fatal("hash mismatch", err)
	}
	var doc snapshot.NewsArticleDocument
	if json.Unmarshal(raw, &doc) != nil || doc.Validate() != nil {
		t.Fatal("bad document")
	}
	if _, err = os.Stat(filepath.Join(dir, ".news-content-cache", "index.json")); err != nil {
		t.Fatal("missing private cache", err)
	}
}
func TestArticleNegativeCacheAndFullRSSAvoidOriginFetch(t *testing.T) {
	dir := t.TempDir()
	config := Config{Feeds: []Feed{{ID: "fixture", Hosts: []string{"example.test"}}}}
	feed := &snapshot.ThreatCatalog{Items: []snapshot.ThreatItem{{Source: "fixture", ID: "a", Summary: "Brief", Dek: "Brief", References: []string{"https://example.test/a"}}}}
	calls := 0
	get := func(context.Context, string, []string) ([]byte, error) {
		calls++
		return nil, errors.New("blocked publisher")
	}
	enrichArticles(context.Background(), dir, feed, config, nil, get)
	enrichArticles(context.Background(), dir, feed, config, nil, get)
	if calls != 1 || feed.Items[0].Article != nil {
		t.Fatal("failed origin repeatedly fetched")
	}
	rss := map[string][]snapshot.NewsBlock{"https://example.test/a": {{Kind: "paragraph", Text: strings.Repeat("Full RSS text is offered by the publisher. ", 20)}}}
	enrichArticles(context.Background(), dir, feed, config, rss, get)
	if calls != 1 || feed.Items[0].Article == nil {
		t.Fatal("full RSS caused site fetch or failed to recover")
	}
}
