package snapshot

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestArticleDocumentAndDescriptorBounds(t *testing.T) {
	doc := NewsArticleDocument{Version: 1, SourceURL: "https://example.test/story", Blocks: []NewsBlock{{Kind: "paragraph", Text: strings.Repeat("text ", 100)}}}
	raw, _ := json.Marshal(doc)
	hash := Digest(raw)
	a := NewsArticle{Name: "news-article-" + hash + ".json", SHA256: hash, Bytes: len(raw), SourceURL: doc.SourceURL}
	if doc.Validate() != nil || a.Validate() != nil {
		t.Fatal("valid article rejected")
	}
	for _, mutate := range []func(*NewsArticle){func(a *NewsArticle) { a.Name = "../../private.json" }, func(a *NewsArticle) { a.SHA256 = "wrong" }, func(a *NewsArticle) { a.Bytes = MaxNewsArticleBytes + 1 }, func(a *NewsArticle) { a.SourceURL = "http://example.test/a" }} {
		bad := a
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("unsafe descriptor accepted")
		}
	}
	for _, kind := range []string{"html", "script", "image", "iframe", "shell"} {
		bad := doc
		bad.Blocks = []NewsBlock{{Kind: kind, Text: "unsafe"}}
		if bad.Validate() == nil {
			t.Fatal("active block accepted", kind)
		}
	}
	doc.Blocks = []NewsBlock{{Kind: "paragraph", Text: strings.Repeat("x", 4097)}}
	if doc.Validate() == nil {
		t.Fatal("oversized block accepted")
	}
}
