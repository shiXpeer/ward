package publish

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyPublicArtifacts(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "signing.key"), []byte("SECRET"), 0600)
	h := Artifacts(dir)
	for _, path := range []string{"/v1/signing.key", "/v1/feed", "/v1/feed.json", "/v1/"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != 404 {
			t.Fatal(path, r.Code)
		}
	}
}

func TestNewsAssetsOnlyServeContentAddressedJPEG(t *testing.T) {
	dir := t.TempDir()
	name := "news-" + strings.Repeat("a", 64) + ".jpg"
	os.WriteFile(filepath.Join(dir, name), []byte("fixture-jpeg"), 0644)
	os.WriteFile(filepath.Join(dir, ".news-image-index.json"), []byte("PRIVATE"), 0600)
	handler := Artifacts(dir)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest("GET", "/v1/"+name, nil))
	if recorder.Code != 200 || recorder.Header().Get("Content-Type") != "image/jpeg" || !strings.Contains(recorder.Header().Get("Cache-Control"), "immutable") {
		t.Fatal(recorder.Code, recorder.Header())
	}
	for _, path := range []string{"/v1/.news-image-index.json", "/v1/news-cover.svg", "/v1/news-nohash.jpg"} {
		recorder = httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest("GET", path, nil))
		if recorder.Code != 404 {
			t.Fatal("private/unvalidated asset exposed", path)
		}
	}
}

func TestSignedArticleDocumentsDoNotExposePrivateCache(t *testing.T) {
	dir := t.TempDir()
	name := "news-article-" + strings.Repeat("a", 64) + ".json"
	os.WriteFile(filepath.Join(dir, name), []byte(`{"version":1,"blocks":[]}`), 0644)
	os.Mkdir(filepath.Join(dir, ".news-content-cache"), 0700)
	os.WriteFile(filepath.Join(dir, ".news-content-cache", "index.json"), []byte("PRIVATE"), 0600)
	handler := Artifacts(dir)
	r := httptest.NewRecorder()
	handler.ServeHTTP(r, httptest.NewRequest("GET", "/v1/"+name, nil))
	if r.Code != 200 || r.Header().Get("Content-Type") != "application/json" || !strings.Contains(r.Header().Get("Cache-Control"), "immutable") {
		t.Fatal(r.Code, r.Header())
	}
	for _, path := range []string{"/v1/.news-content-cache/index.json", "/v1/article.json", "/v1/news-article-invalid.json"} {
		r := httptest.NewRecorder()
		handler.ServeHTTP(r, httptest.NewRequest("GET", path, nil))
		if r.Code != 404 {
			t.Fatal("private/unvalidated content exposed", path)
		}
	}
}
