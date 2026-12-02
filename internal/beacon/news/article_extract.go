package news

import (
	"bytes"
	"encoding/json"
	stdhtml "html"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
	"shixpeer.com/ward/internal/snapshot"
)

// Content is parsed into inert native-text blocks, never rendered as remote HTML.
func articleBlocks(raw []byte) []snapshot.NewsBlock {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var structured []snapshot.NewsBlock
	walkNodes(doc, func(n *html.Node) {
		if n.Type != html.ElementNode || n.Data != "script" || !strings.EqualFold(attribute(n, "type"), "application/ld+json") {
			return
		}
		var value any
		if json.Unmarshal([]byte(nodeText(n)), &value) != nil {
			return
		}
		var visit func(any)
		visit = func(v any) {
			switch x := v.(type) {
			case []any:
				for _, e := range x {
					visit(e)
				}
			case map[string]any:
				kind, _ := json.Marshal(x["@type"])
				if strings.Contains(strings.ToLower(string(kind)), "article") || strings.Contains(strings.ToLower(string(kind)), "blogposting") {
					if body, ok := x["articleBody"].(string); ok {
						blocks := textBlocks(body)
						if blockLength(blocks) > blockLength(structured) {
							structured = blocks
						}
					}
				}
				if graph, ok := x["@graph"]; ok {
					visit(graph)
				}
			}
		}
		visit(value)
	})
	if blockLength(structured) >= 400 {
		return structured
	}
	var best []snapshot.NewsBlock
	bestScore := 0
	walkNodes(doc, func(n *html.Node) {
		if n.Type != html.ElementNode || excludedAncestor(n) {
			return
		}
		identity := strings.ToLower(attribute(n, "class") + " " + attribute(n, "id"))
		specific := strings.Contains(strings.ToLower(attribute(n, "itemprop")), "articlebody")
		compact := strings.Map(func(r rune) rune {
			if r == '-' || r == '_' || unicode.IsSpace(r) {
				return -1
			}
			return r
		}, identity)
		for _, token := range []string{"articlebody", "articlecontent", "entrycontent", "postcontent", "contentbody", "storybody", "storycontent"} {
			specific = specific || strings.Contains(compact, token)
		}
		for _, token := range []string{"article-body", "article-content", "entry-content", "post-content", "content-body", "story-body", "story-content"} {
			specific = specific || strings.Contains(identity, token)
		}
		if !specific && n.Data != "article" && n.Data != "main" && attribute(n, "role") != "main" {
			return
		}
		blocks := domBlocks(n)
		length := blockLength(blocks)
		if length < 400 {
			return
		}
		score := length
		if specific {
			score += 100000
		} else if n.Data == "article" {
			score += 50000
		}
		if score > bestScore {
			bestScore = score
			best = blocks
		}
	})
	return best
}
func attribute(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}
func walkNodes(n *html.Node, visit func(*html.Node)) {
	visit(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkNodes(c, visit)
	}
}
func excluded(n *html.Node) bool {
	if n.Type != html.ElementNode {
		return false
	}
	switch n.Data {
	case "script", "style", "nav", "aside", "footer", "header", "form", "button", "iframe", "svg", "noscript":
		return true
	}
	s := strings.ToLower(attribute(n, "class") + " " + attribute(n, "id") + " " + attribute(n, "role"))
	for _, word := range []string{"advert", "sponsor", "newsletter", "subscribe", "sidebar", "related-", "related_", "share-", "sharing", "social-", "cookie", "breadcrumb", "comment", "navigation", "paywall", "promo-", "article-callout"} {
		if strings.Contains(s, word) {
			return true
		}
	}
	return attribute(n, "aria-hidden") == "true" || attribute(n, "hidden") != ""
}
func excludedAncestor(n *html.Node) bool {
	for ; n != nil; n = n.Parent {
		if excluded(n) {
			return true
		}
	}
	return false
}
func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x != n && excluded(x) {
			return
		}
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
			b.WriteByte(' ')
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}
func cleanText(s string) string {
	for i := 0; i < 3; i++ {
		next := stdhtml.UnescapeString(s)
		if next == s {
			break
		}
		s = next
	}
	s = blocks.ReplaceAllString(s, " ")
	s = tags.ReplaceAllString(s, " ")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
func boundedText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	if i := strings.LastIndexByte(s, ' '); i > n/2 {
		s = s[:i]
	}
	return s
}
func domBlocks(n *html.Node) []snapshot.NewsBlock {
	out := []snapshot.NewsBlock{}
	seen := map[string]bool{}
	total := 0
	var visit func(*html.Node)
	visit = func(x *html.Node) {
		if excluded(x) || len(out) >= 96 || total >= 48<<10 {
			return
		}
		kind := ""
		if x.Type == html.ElementNode {
			switch x.Data {
			case "p", "blockquote":
				kind = "paragraph"
			case "h2", "h3", "h4":
				kind = "heading"
			case "li":
				kind = "list"
			case "pre":
				kind = "code"
			}
		}
		if kind != "" {
			text := cleanText(nodeText(x))
			minimum := 20
			if kind == "heading" || kind == "list" {
				minimum = 3
			}
			if len(text) < minimum || seen[text] {
				return
			}
			seen[text] = true
			for len(text) > 0 && len(out) < 96 && total < 48<<10 {
				part := boundedText(text, min(4096, (48<<10)-total))
				if part == "" {
					break
				}
				total += len(part)
				out = append(out, snapshot.NewsBlock{Kind: kind, Text: part})
				text = strings.TrimSpace(text[len(part):])
			}
			return
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			visit(c)
		}
	}
	visit(n)
	return out
}
func textBlocks(s string) []snapshot.NewsBlock {
	if strings.Contains(s, "<p") || strings.Contains(s, "<div") {
		doc, err := html.Parse(strings.NewReader("<article>" + s + "</article>"))
		if err == nil {
			return domBlocks(doc)
		}
	}
	out := []snapshot.NewsBlock{}
	total := 0
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		text := cleanText(line)
		if len(text) < 20 {
			continue
		}
		for len(text) > 0 && len(out) < 96 && total < 48<<10 {
			part := boundedText(text, min(4096, (48<<10)-total))
			if part == "" {
				break
			}
			out = append(out, snapshot.NewsBlock{Kind: "paragraph", Text: part})
			total += len(part)
			text = strings.TrimSpace(text[len(part):])
		}
	}
	return out
}
func blockLength(blocks []snapshot.NewsBlock) int {
	n := 0
	for _, b := range blocks {
		n += len(b.Text)
	}
	return n
}
