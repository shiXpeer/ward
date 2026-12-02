package database

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shixpeer.com/ward/internal/beacon/exporter"
	"shixpeer.com/ward/internal/beacon/publish"
	"shixpeer.com/ward/internal/snapshot"
)

func TestNewsRefreshNeverDownloadsOrInstallsDatabase(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	public := filepath.Join(dir, "public")
	catalog := makeCatalog(t, filepath.Join(dir, "catalog"), "1")
	first, err := exporter.Export(ctx, public, catalog, key, "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	var objects atomic.Int32
	handler := publish.Artifacts(public)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/manifest.json" {
			objects.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	c := Client{URL: server.URL + "/v1/manifest.json", HTTP: server.Client(), TrustedKey: pub, Dir: filepath.Join(dir, "agent"), Now: func() time.Time { return now.Add(3 * time.Second) }}
	if _, err = c.Update(ctx); err != nil {
		t.Fatal(err)
	}
	pointerFile := filepath.Join(c.Dir, "current.json")
	before, _ := os.ReadFile(pointerFile)
	objects.Store(0)
	stories := &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []snapshot.ThreatItem{{Source: "fixture", ID: "story", Headline: "A clear news headline", Dek: "Short description", Kind: "news", Publisher: "Fixture", Published: now.Format(time.RFC3339), References: []string{"https://example.test/story"}}}}
	newer, err := exporter.RefreshNews(ctx, public, key, now.Add(time.Second), stories)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.NewsManifest(ctx)
	if err != nil || got.Revision != newer.Revision || len(got.Threats.Items) != 1 {
		t.Fatal(got, err)
	}
	if objects.Load() != 0 {
		t.Fatal("news fetched database artifacts")
	}
	after, _ := os.ReadFile(pointerFile)
	if string(before) != string(after) {
		t.Fatal("news changed installed database pointer")
	}
	if _, err = c.NewsManifest(ctx); err != nil {
		t.Fatal("304 metadata refresh failed", err)
	}
	raw, _ := snapshot.Sign(first, key)
	os.WriteFile(filepath.Join(public, "manifest.json"), raw, 0644)
	if _, err = c.NewsManifest(ctx); err == nil {
		t.Fatal("news rollback accepted")
	}
	if _, err = c.Check(ctx); err == nil {
		t.Fatal("database check ignored verified news rollback floor")
	}
	if _, err = c.Update(ctx); err == nil {
		t.Fatal("database install ignored verified news rollback floor")
	}
	conflict := newer
	conflict.Threats = nil
	raw, _ = snapshot.Sign(conflict, key)
	os.WriteFile(filepath.Join(public, "manifest.json"), raw, 0644)
	if _, err = c.NewsManifest(ctx); err == nil {
		t.Fatal("conflicting revision accepted")
	}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ = snapshot.Sign(newer, wrong)
	os.WriteFile(filepath.Join(public, "manifest.json"), raw, 0644)
	if _, err = c.NewsManifest(ctx); err == nil {
		t.Fatal("wrong key accepted")
	}
	raw, _ = snapshot.Sign(newer, key)
	os.WriteFile(filepath.Join(public, "manifest.json"), raw, 0644)
	c.Now = func() time.Time { return now.Add(2 * time.Hour) }
	if _, err = c.NewsManifest(ctx); err == nil {
		t.Fatal("expired news accepted")
	}
	after, _ = os.ReadFile(pointerFile)
	if string(before) != string(after) || objects.Load() != 0 {
		t.Fatal("rejected news changed database")
	}
	// First-use news needs no installed database, even when objects are unavailable.
	c.Dir = filepath.Join(dir, "news-only")
	c.Now = func() time.Time { return now.Add(3 * time.Second) }
	if _, err = c.NewsManifest(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(c.Dir, "objects")); !os.IsNotExist(err) {
		t.Fatal("news created object store")
	}
	if _, err = os.Stat(filepath.Join(c.Dir, "current.json")); !os.IsNotExist(err) {
		t.Fatal("news installed database")
	}
	if !strings.HasPrefix(c.URL, "https://") {
		t.Fatal("fixture must exercise TLS")
	}
}
