package snapshot

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const MaxNewsArticleBytes = 64 << 10

var NewsArticleName = regexp.MustCompile(`^news-article-[a-f0-9]{64}\.json$`)

type NewsArticle struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Bytes     int    `json:"bytes"`
	SourceURL string `json:"source_url"`
}
type NewsBlock struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}
type NewsArticleDocument struct {
	Truncated bool        `json:"truncated,omitempty"`
	Version   int         `json:"version"`
	SourceURL string      `json:"source_url"`
	Blocks    []NewsBlock `json:"blocks"`
}

func (a *NewsArticle) Validate() error {
	if a == nil {
		return nil
	}
	u, e := url.Parse(a.SourceURL)
	if !NewsArticleName.MatchString(a.Name) || a.Name != "news-article-"+a.SHA256+".json" || a.Bytes < 1 || a.Bytes > MaxNewsArticleBytes || len(a.SourceURL) > 2048 || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid news article descriptor")
	}
	return nil
}
func (d NewsArticleDocument) Validate() error {
	if d.Version != 1 || len(d.Blocks) < 1 || len(d.Blocks) > 96 {
		return errors.New("invalid article document")
	}
	u, err := url.Parse(d.SourceURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || len(d.SourceURL) > 2048 {
		return errors.New("invalid article source")
	}
	total := 0
	for _, b := range d.Blocks {
		if b.Kind != "paragraph" && b.Kind != "heading" && b.Kind != "list" && b.Kind != "code" {
			return errors.New("unsupported article block")
		}
		if strings.TrimSpace(b.Text) == "" || len(b.Text) > 4096 || !utf8.ValidString(b.Text) || strings.ContainsRune(b.Text, 0) {
			return errors.New("invalid article text")
		}
		total += len(b.Text)
	}
	raw, e := json.Marshal(d)
	if e != nil || total > 48<<10 || len(raw) > MaxNewsArticleBytes {
		return errors.New("article exceeds size limit")
	}
	return nil
}
