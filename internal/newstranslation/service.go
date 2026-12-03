package newstranslation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/filelock"
	"shixpeer.com/ward/internal/identity"
	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/snapshot"
)

var languages = map[string]string{"ru": "RU", "uk": "UK", "pl": "PL", "de": "DE", "fr": "FR", "es": "ES", "it": "IT", "pt": "PT-PT", "ja": "JA", "zh": "ZH", "en": "EN-US"}

type Config struct {
	PublicDir         string `json:"public_dir"`
	CacheDir          string `json:"cache_dir"`
	ProviderKeyFile   string `json:"provider_key_file"`
	SigningKeyFile    string `json:"signing_key_file"`
	FeedKeyFile       string `json:"feed_key_file"`
	MonthlyCharacters int    `json:"monthly_characters"`
}
type Service struct {
	cfg         Config
	key         ed25519.PrivateKey
	trusted     ed25519.PublicKey
	providerKey string
	translate   func(context.Context, string, []string) ([]string, error)
	slots       chan struct{}
}
type Story struct {
	Source      string `json:"source"`
	ID          string `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Headline    string `json:"headline"`
	Dek         string `json:"dek"`
	Summary     string `json:"summary"`
	Advice      string `json:"advice"`
}
type Document struct {
	Purpose    string               `json:"purpose"`
	Version    int                  `json:"version"`
	Language   string               `json:"language"`
	Stories    []Story              `json:"stories,omitempty"`
	Source     string               `json:"source,omitempty"`
	ID         string               `json:"id,omitempty"`
	ArticleSHA string               `json:"article_sha256,omitempty"`
	Blocks     []snapshot.NewsBlock `json:"blocks,omitempty"`
}

func Fingerprint(s snapshot.ThreatItem) string {
	return snapshot.Digest([]byte(strings.Join([]string{s.Headline, s.Dek, s.Summary, s.Advice}, "\x00")))
}
func readBounded(path string, n int) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(n)+1))
	if e != nil || len(b) > n {
		return nil, errors.New("translation input exceeds limit")
	}
	return b, nil
}
func New(c Config) (*Service, error) {
	if c.MonthlyCharacters < 1 || c.MonthlyCharacters > 10000000 {
		return nil, errors.New("set translation monthly character budget (1..10000000)")
	}
	for _, p := range []string{c.PublicDir, c.CacheDir, c.ProviderKeyFile, c.SigningKeyFile, c.FeedKeyFile} {
		if !filepath.IsAbs(p) {
			return nil, errors.New("translation paths must be absolute")
		}
	}
	k, e := identity.Private(c.SigningKeyFile)
	if e != nil {
		return nil, e
	}
	p, e := identity.Public(c.FeedKeyFile)
	if e != nil {
		return nil, e
	}
	if bytes.Equal(k.Public().(ed25519.PublicKey), p) {
		return nil, errors.New("translation signing key must differ from database signing key")
	}
	info, e := os.Stat(c.ProviderKeyFile)
	if e != nil || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("translation provider key must be private")
	}
	raw, e := readBounded(c.ProviderKeyFile, 4096)
	if e != nil {
		return nil, e
	}
	apiKey := strings.TrimSpace(string(raw))
	if apiKey == "" || len(apiKey) > 256 {
		return nil, errors.New("invalid translation provider key")
	}
	if e = os.MkdirAll(c.CacheDir, 0700); e != nil {
		return nil, e
	}
	client, e := netpolicy.Client("", []string{"api.deepl.com", "api-free.deepl.com"})
	if e != nil {
		return nil, e
	}
	client.Timeout = 30 * time.Second
	s := &Service{cfg: c, key: k, trusted: p, providerKey: apiKey, slots: make(chan struct{}, 8)}
	s.translate = func(ctx context.Context, lang string, texts []string) ([]string, error) {
		return deepL(ctx, client, apiKey, lang, texts)
	}
	return s, nil
}
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" || r.URL.Path != "/v1/news-translations" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	for k, v := range q {
		if (k != "lang" && k != "source" && k != "id" && k != "article") || len(v) != 1 || len(v[0]) > 256 {
			http.Error(w, "invalid translation request", 400)
			return
		}
	}
	lang := q.Get("lang")
	target, ok := languages[lang]
	if !ok {
		http.Error(w, "unsupported news language", 400)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "translation busy", 429)
		return
	}
	// Finish bounded shared work when a reader navigates away, so another reader
	// reuses the result instead of paying for the same cancelled provider batch.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 80*time.Second)
	defer cancel()
	raw, e := readBounded(filepath.Join(s.cfg.PublicDir, "manifest.json"), snapshot.MaxManifest)
	if e != nil {
		http.Error(w, "news unavailable", 503)
		return
	}
	m, e := snapshot.Verify(raw, s.trusted, time.Now())
	if e != nil || m.Threats == nil || m.Threats.TranslationKey != base64.StdEncoding.EncodeToString(s.key.Public().(ed25519.PublicKey)) {
		http.Error(w, "translation source unavailable", 503)
		return
	}
	doc := Document{Purpose: "ward.news-translation.v1", Version: 1, Language: lang}
	texts := []string{}
	body := q.Get("article") != ""
	if !body {
		if q.Get("source") != "" || q.Get("id") != "" {
			http.Error(w, "invalid translation scope", 400)
			return
		}
		for _, item := range m.Threats.Items {
			if item.Headline == "" {
				continue
			}
			doc.Stories = append(doc.Stories, Story{Source: item.Source, ID: item.ID, Fingerprint: Fingerprint(item)})
			texts = append(texts, item.Headline, item.Dek, item.Summary, item.Advice)
		}
	} else {
		var item *snapshot.ThreatItem
		for i := range m.Threats.Items {
			v := &m.Threats.Items[i]
			if v.Source == q.Get("source") && v.ID == q.Get("id") {
				item = v
				break
			}
		}
		if item == nil || item.Article == nil || item.Article.SHA256 != q.Get("article") {
			http.Error(w, "news changed; refresh news", 409)
			return
		}
		raw, e = readBounded(filepath.Join(s.cfg.PublicDir, item.Article.Name), snapshot.MaxNewsArticleBytes)
		var original snapshot.NewsArticleDocument
		if e != nil || len(raw) != item.Article.Bytes || snapshot.Digest(raw) != item.Article.SHA256 || json.Unmarshal(raw, &original) != nil || original.Validate() != nil {
			http.Error(w, "article unavailable", 503)
			return
		}
		doc.Source, doc.ID, doc.ArticleSHA = item.Source, item.ID, item.Article.SHA256
		doc.Blocks = original.Blocks
		for _, block := range doc.Blocks {
			if block.Kind == "code" {
				texts = append(texts, "")
			} else {
				texts = append(texts, block.Text)
			}
		}
	}
	unlock, e := filelock.Acquire(ctx, filepath.Join(s.cfg.CacheDir, "translation.lock"), false)
	if e != nil {
		http.Error(w, "translation busy", 503)
		return
	}
	defer unlock()
	translated, e := s.batch(ctx, lang, target, texts)
	if e != nil {
		log.Printf("news translation: %v", e)
		w.Header().Set("Retry-After", "120")
		http.Error(w, "translation temporarily unavailable; original available", 503)
		return
	}
	if body {
		for i := range doc.Blocks {
			if doc.Blocks[i].Kind != "code" {
				doc.Blocks[i].Text = translated[i]
			}
		}
	} else {
		for i := range doc.Stories {
			d := &doc.Stories[i]
			d.Headline, d.Dek, d.Summary, d.Advice = translated[4*i], translated[4*i+1], translated[4*i+2], translated[4*i+3]
		}
	}
	payload, e := json.Marshal(doc)
	if e != nil || len(payload) > 512<<10 {
		http.Error(w, "translated news exceeds limit", 503)
		return
	}
	reply, _ := json.Marshal(snapshot.Envelope{Payload: payload, Signature: ed25519.Sign(s.key, payload)})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(reply)
	s.prune()
}

type usage struct {
	BlockedUntil time.Time `json:"blocked_until,omitempty"`
	Month        string    `json:"month"`
	Characters   int       `json:"characters"`
}

func (s *Service) batch(ctx context.Context, lang, target string, texts []string) ([]string, error) {
	out := make([]string, len(texts))
	pending := []int{}
	paths := make([]string, len(texts))
	unique := map[string]int{}
	repeat := map[int]int{}
	for i, text := range texts {
		if text == "" {
			continue
		}
		path := filepath.Join(s.cfg.CacheDir, "segment-"+snapshot.Digest([]byte("v1\x00"+lang+"\x00"+text))+".json")
		paths[i] = path
		if first, ok := unique[path]; ok {
			repeat[i] = first
			continue
		}
		unique[path] = i
		if raw, e := readBounded(path, 20000); e == nil {
			var value string
			if json.Unmarshal(raw, &value) == nil && value != "" && len(value) <= 16384 {
				out[i] = value
				continue
			}
		}
		pending = append(pending, i)
	}
	for len(pending) > 0 {
		ids := []int{}
		xmls := []string{}
		tokens := [][]string{}
		size := 0
		chars := 0
		for len(pending) > 0 && len(ids) < 40 {
			i := pending[0]
			x, t := protect(texts[i])
			if len(ids) > 0 && size+len(x) > 55000 {
				break
			}
			pending = pending[1:]
			ids = append(ids, i)
			xmls = append(xmls, x)
			tokens = append(tokens, t)
			size += len(x)
			chars += utf8.RuneCountInString(x)
		}
		var used usage
		raw, e := readBounded(filepath.Join(s.cfg.CacheDir, "usage.json"), 1024)
		if e == nil && json.Unmarshal(raw, &used) != nil {
			return nil, errors.New("invalid translation budget state")
		}
		if e != nil && !os.IsNotExist(e) {
			return nil, e
		}
		month := time.Now().UTC().Format("2006-01")
		if used.Month != month {
			used = usage{Month: month}
		}
		if used.BlockedUntil.After(time.Now()) {
			return nil, errors.New("translation provider cooling down")
		}
		if used.Characters < 0 || used.Characters+chars > s.cfg.MonthlyCharacters {
			return nil, errors.New("translation budget reached")
		}
		used.Characters += chars
		raw, _ = json.Marshal(used)
		if e = atomicfile.Write(filepath.Join(s.cfg.CacheDir, "usage.json"), raw, 0600); e != nil {
			return nil, e
		}
		result, e := s.translate(ctx, target, xmls)
		if e != nil || len(result) != len(ids) {
			used.BlockedUntil = time.Now().Add(2 * time.Minute)
			if e != nil && strings.Contains(e.Error(), "456") {
				used.BlockedUntil = time.Now().Add(6 * time.Hour)
			}
			raw, _ = json.Marshal(used)
			_ = atomicfile.Write(filepath.Join(s.cfg.CacheDir, "usage.json"), raw, 0600)
			if e != nil {
				log.Printf("news translation provider: %v", e)
			}
			return nil, errors.New("translation provider unavailable")
		}
		for j, i := range ids {
			value, e := restore(result[j], tokens[j])
			if e != nil {
				return nil, e
			}
			out[i] = value
			raw, _ = json.Marshal(value)
			if e = atomicfile.Write(paths[i], raw, 0600); e != nil {
				return nil, e
			}
		}
	}
	for i, first := range repeat {
		out[i] = out[first]
	}
	return out, nil
}
func (s *Service) prune() {
	entries, _ := os.ReadDir(s.cfg.CacheDir)
	type file struct {
		name string
		size int64
		t    time.Time
	}
	files := []file{}
	var total int64
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "segment-") {
			continue
		}
		if i, err := e.Info(); err == nil {
			files = append(files, file{e.Name(), i.Size(), i.ModTime()})
			total += i.Size()
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].t.Before(files[j].t) })
	count := len(files)
	for _, f := range files {
		if count <= 20000 && total <= 64<<20 {
			break
		}
		_ = os.Remove(filepath.Join(s.cfg.CacheDir, f.name))
		count--
		total -= f.size
	}
}
