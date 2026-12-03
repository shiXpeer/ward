package newstranslation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"shixpeer.com/ward/internal/compactdb"
	"shixpeer.com/ward/internal/snapshot"
)

func fixture(t *testing.T) (*Service, *atomic.Int32) {
	t.Helper()
	pub, root, _ := ed25519.GenerateKey(rand.Reader)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache")
	os.Mkdir(cache, 0700)
	s := &Service{cfg: Config{PublicDir: dir, CacheDir: cache, MonthlyCharacters: 100000}, key: key, trusted: pub, slots: make(chan struct{}, 8)}
	calls := &atomic.Int32{}
	s.translate = func(_ context.Context, _ string, texts []string) ([]string, error) {
		calls.Add(1)
		out := make([]string, len(texts))
		for i, v := range texts {
			out[i] = strings.ReplaceAll(v, "Hello", "Привет")
		}
		return out, nil
	}
	doc := snapshot.NewsArticleDocument{Version: 1, SourceURL: "https://publisher.test/article", Blocks: []snapshot.NewsBlock{{Kind: "paragraph", Text: "Hello CVE-2026-1234 version 1.2.3"}, {Kind: "code", Text: "command --version"}}}
	raw, _ := json.Marshal(doc)
	hash := snapshot.Digest(raw)
	name := "news-article-" + hash + ".json"
	os.WriteFile(filepath.Join(dir, name), raw, 0600)
	item := snapshot.ThreatItem{Source: "fixture", ID: "one", References: []string{"https://publisher.test/article"}, Headline: "Hello CVE-2026-1234", Dek: "Hello version 1.2.3", Summary: "Hello version 1.2.3", Kind: "news", Publisher: "Fixture", Published: time.Now().UTC().Format(time.RFC3339), Article: &snapshot.NewsArticle{Name: name, SHA256: hash, Bytes: len(raw), SourceURL: doc.SourceURL}}
	m := snapshot.Manifest{Version: 3, Format: compactdb.Format, Revision: 1, CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Profile: compactdb.All, Generation: strings.Repeat("a", 64), Sources: []compactdb.SourceStatus{{ID: "fixture"}}, Objects: []snapshot.Object{{Slot: compactdb.Slot("v", "fixture"), SHA256: strings.Repeat("b", 64), Bytes: compactdb.HeaderSize, Rows: 1}}, Threats: &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", TranslationKey: base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), Items: []snapshot.ThreatItem{item}}}
	raw, _ = snapshot.Sign(m, root)
	if _, e := snapshot.Verify(raw, pub, time.Now()); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600)
	return s, calls
}
func TestSignedTranslationsCacheAcrossReadersAndKeepCode(t *testing.T) {
	s, calls := fixture(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru", nil))
			if r.Code != 200 {
				t.Error(r.Code, r.Body.String())
				return
			}
			var e snapshot.Envelope
			json.Unmarshal(r.Body.Bytes(), &e)
			if !ed25519.Verify(s.key.Public().(ed25519.PublicKey), e.Payload, e.Signature) {
				t.Error("unsigned translation")
			}
			var d Document
			json.Unmarshal(e.Payload, &d)
			if d.Purpose != "ward.news-translation.v1" || d.Language != "ru" || len(d.Stories) != 1 || d.Stories[0].Headline != "Привет CVE-2026-1234" || !strings.Contains(d.Stories[0].Dek, "1.2.3") {
				t.Error(d)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("duplicate provider work", calls.Load())
	}
	raw, _ := os.ReadFile(filepath.Join(s.cfg.PublicDir, "manifest.json"))
	m, _ := snapshot.Verify(raw, s.trusted, time.Now())
	a := m.Threats.Items[0].Article
	r := httptest.NewRecorder()
	s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru&source=fixture&id=one&article="+a.SHA256, nil))
	var env snapshot.Envelope
	json.Unmarshal(r.Body.Bytes(), &env)
	var d Document
	json.Unmarshal(env.Payload, &d)
	if r.Code != 200 || d.Blocks[1].Text != "command --version" || d.Blocks[0].Text != "Привет CVE-2026-1234 version 1.2.3" {
		t.Fatal(r.Code, d)
	}
}
func TestNoArbitraryTranslationAndBadPublicationDoesNotCallProvider(t *testing.T) {
	s, calls := fixture(t)
	for _, url := range []string{"/v1/news-translations?lang=xx", "/v1/news-translations?lang=ru&text=private", "/v1/news-translations?lang=ru&url=https://evil.test", "/v1/news-translations?lang=ru&lang=de", "/v1/news-translations?lang=ru&id=unknown", "/v1/news-translations?lang=ru&article=bad"} {
		r := httptest.NewRecorder()
		s.ServeHTTP(r, httptest.NewRequest("GET", url, nil))
		if r.Code == 200 {
			t.Fatal("accepted untrusted scope", url)
		}
	}
	os.WriteFile(filepath.Join(s.cfg.PublicDir, "manifest.json"), []byte(`{}`), 0600)
	r := httptest.NewRecorder()
	s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru", nil))
	if r.Code != 503 || calls.Load() != 0 {
		t.Fatal(r.Code, calls.Load())
	}
}
func TestProtectedIdentifiersAndBudget(t *testing.T) {
	source := "Hello CVE-2026-1234 1.2.3_4 https://example.test/a?b=1 `run --check`"
	xml, tokens := protect(source)
	out, e := restore(strings.ReplaceAll(xml, "Hello", "Привет"), tokens)
	if e != nil || !strings.Contains(out, "CVE-2026-1234 1.2.3_4 https://example.test/a?b=1 `run --check`") {
		t.Fatal(e, out)
	}
	if _, e := restore(strings.ReplaceAll(xml, "CVE-2026-1234", "CVE-2026-9999"), tokens); e == nil {
		t.Fatal("changed identifier accepted")
	}
	s, calls := fixture(t)
	s.cfg.MonthlyCharacters = 1
	r := httptest.NewRecorder()
	s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru", nil))
	if r.Code != 503 || calls.Load() != 0 {
		t.Fatal("budget exceeded", r.Code, calls.Load())
	}
}

func TestProviderFailureBacksOffWithoutRetryingEachReader(t *testing.T) {
	s, calls := fixture(t)
	s.translate = func(context.Context, string, []string) ([]string, error) {
		calls.Add(1)
		return nil, fmt.Errorf("translation provider status 456")
	}
	for i := 0; i < 2; i++ {
		r := httptest.NewRecorder()
		s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru", nil))
		if r.Code != 503 {
			t.Fatal(r.Code)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("provider retried during quota cooldown", calls.Load())
	}
}

func TestDepartingReaderStillWarmsSharedCache(t *testing.T) {
	s, calls := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRecorder()
	s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru", nil).WithContext(ctx))
	if r.Code != 200 || calls.Load() != 1 {
		t.Fatal(r.Code, calls.Load())
	}
	r = httptest.NewRecorder()
	s.ServeHTTP(r, httptest.NewRequest("GET", "/v1/news-translations?lang=ru", nil))
	if r.Code != 200 || calls.Load() != 1 {
		t.Fatal("departing reader caused duplicate provider work", r.Code, calls.Load())
	}
}

func TestTranslationServiceRejectsDatabaseSigningKeyReuse(t *testing.T) {
	s, _ := fixture(t)
	dir := t.TempDir()
	private, _ := x509.MarshalPKCS8PrivateKey(s.key)
	public, _ := x509.MarshalPKIXPublicKey(s.key.Public())
	keyPath := filepath.Join(dir, "signing.key")
	pubPath := filepath.Join(dir, "feed.pub")
	apiPath := filepath.Join(dir, "provider.key")
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600)
	os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0600)
	os.WriteFile(apiPath, []byte("synthetic-provider-key:fx"), 0600)
	_, e := New(Config{PublicDir: dir, CacheDir: filepath.Join(dir, "cache"), SigningKeyFile: keyPath, FeedKeyFile: pubPath, ProviderKeyFile: apiPath, MonthlyCharacters: 100000})
	if e == nil || !strings.Contains(e.Error(), "differ") {
		t.Fatal("database signing key accepted by online translator", e)
	}
}
