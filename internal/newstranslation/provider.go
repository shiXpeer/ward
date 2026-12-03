// Package newstranslation translates only public, verified Ward news. It never
// accepts user text, inventory, diagnostics, publisher URLs or executable rules.
package newstranslation

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

var protected = regexp.MustCompile("(?s)```.*?```|`[^`\\n]+`|https?://[^\\s<>()\"]+|\\b(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-zA-Z0-9-]+|v?[0-9]+(?:\\.[0-9]+)+(?:[_+~-][a-zA-Z0-9.-]+)?)\\b")

func protect(text string) (string, []string) {
	tokens := []string{}
	var b strings.Builder
	b.WriteString("<text>")
	last := 0
	for _, m := range protected.FindAllStringIndex(text, -1) {
		b.WriteString(html.EscapeString(text[last:m[0]]))
		token := text[m[0]:m[1]]
		fmt.Fprintf(&b, "<keep id=\"%d\">%s</keep>", len(tokens), html.EscapeString(token))
		tokens = append(tokens, token)
		last = m[1]
	}
	b.WriteString(html.EscapeString(text[last:]))
	b.WriteString("</text>")
	return b.String(), tokens
}
func restore(raw string, tokens []string) (string, error) {
	d := xml.NewDecoder(strings.NewReader(raw))
	var out strings.Builder
	depth := 0
	seen := map[int]bool{}
	root := false
	for {
		tok, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", errors.New("invalid translated markup")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 && t.Name.Local == "text" && !root {
				root = true
				depth = 1
				continue
			}
			if depth != 1 || t.Name.Local != "keep" {
				return "", errors.New("unsupported translated markup")
			}
			id := -1
			for _, a := range t.Attr {
				if a.Name.Local == "id" {
					id, _ = strconv.Atoi(a.Value)
				}
			}
			if id < 0 || id >= len(tokens) || seen[id] {
				return "", errors.New("protected identifier mismatch")
			}
			var text string
			if e = d.DecodeElement(&text, &t); e != nil || text != tokens[id] {
				return "", errors.New("protected identifier changed")
			}
			seen[id] = true
			out.WriteString(text)
		case xml.EndElement:
			if t.Name.Local != "text" || depth != 1 {
				return "", errors.New("invalid translated root")
			}
			depth = 0
		case xml.CharData:
			if depth == 1 {
				out.Write(t)
			} else if strings.TrimSpace(string(t)) != "" {
				return "", errors.New("text outside translated root")
			}
		case xml.Directive:
			return "", errors.New("translated directive rejected")
		}
	}
	text := strings.TrimSpace(out.String())
	if !root || depth != 0 || len(seen) != len(tokens) || text == "" || len(text) > 16384 {
		return "", errors.New("invalid translated text")
	}
	return text, nil
}
func deepL(ctx context.Context, client *http.Client, key, lang string, texts []string) ([]string, error) {
	host := "api.deepl.com"
	if strings.HasSuffix(key, ":fx") {
		host = "api-free.deepl.com"
	}
	body, _ := json.Marshal(map[string]any{"text": texts, "target_lang": lang, "tag_handling": "xml", "ignore_tags": []string{"keep"}, "split_sentences": "nonewlines"})
	if len(body) > 120000 || len(texts) > 40 {
		return nil, errors.New("translation batch exceeds limit")
	}
	req, e := http.NewRequestWithContext(ctx, "POST", "https://"+host+"/v2/translate", bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "DeepL-Auth-Key "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Ward-NewsTranslation/1.0")
	res, e := client.Do(req)
	if e != nil {
		return nil, errors.New("translation provider unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("translation provider status %d", res.StatusCode)
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(raw) > 2<<20 {
		return nil, errors.New("translation response exceeds limit")
	}
	var result struct {
		Translations []struct {
			Text string `json:"text"`
		} `json:"translations"`
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Translations) != len(texts) {
		return nil, errors.New("translation response mismatch")
	}
	out := make([]string, len(texts))
	for i, r := range result.Translations {
		out[i] = r.Text
	}
	return out, nil
}
