package source

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const certFRFixture = `{"reference":"CERTFR-2026-ALE-0001","title":"Synthetic vulnerability","summary":"Review vendor fixes","content":"Untrusted prose is never a command","affected_systems":[{"description":"Versions before vendor fix"}],"cves":[{"name":"CVE-2026-12345"},{"name":"CVE-2026-23456"},{"name":"CVE-2026-12345"}],"revisions":[{"revision_date":"2026-12-01T00:00:00.000000"}],"closed_at":"2026-12-02","links":[{"url":"https://example.org/fix"},{"url":"file:///etc/passwd"}]}`

func TestCERTFRSeparatesCVEsWithoutInventingRules(t *testing.T) {
	var rows []Advisory
	err := streamCERTFR(strings.NewReader(certFRFixture), "https://example.org/alerte/CERTFR-2026-ALE-0001/json/", func(a Advisory) error { rows = append(rows, a); return nil })
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	for _, a := range rows {
		if len(a.Aliases) != 1 || a.ID != "CERTFR-2026-ALE-0001:"+a.Aliases[0] || a.KnownExploited || a.Withdrawn || len(a.Affected) != 0 || a.UnmappedAffected != 1 || len(a.Raw) == 0 || len(a.References) != 2 || a.Modified.IsZero() {
			t.Fatalf("unsafe normalization: %+v", a)
		}
	}
	for _, raw := range []string{strings.Replace(certFRFixture, "CVE-2026-12345", "not-a-cve", 1), strings.Replace(certFRFixture, "CERTFR-2026-ALE-0001", "../../escape", 1), `{}`, strings.Repeat("x", 2<<20+1)} {
		if err := streamCERTFR(strings.NewReader(raw), "https://example.org/alerte/CERTFR-2026-ALE-0001/json/", func(Advisory) error { return nil }); err == nil {
			t.Fatal("accepted malformed document")
		}
	}
}

func TestCERTFRPrepareRevisionCacheAndFailClosed(t *testing.T) {
	detailRequests := 0
	revision := "2026-12-01T00:00:00"
	escape := false
	fail := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/alerte/json/":
			path := "/alerte/CERTFR-2026-ALE-0001/json/"
			if escape {
				path = "https://outside.invalid/steal"
			}
			fmt.Fprintf(w, `[{"reference":"CERTFR-2026-ALE-0001","last_revision_date":%q,"json_url":%q}]`, revision, path)
		case "/alerte/CERTFR-2026-ALE-0001/json/":
			detailRequests++
			if fail {
				http.Error(w, "slow down", 429)
				return
			}
			fmt.Fprint(w, certFRFixture)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "config.json")
	body := fmt.Sprintf(`{"sources":[{"id":"certfr","type":"certfr","enabled":true,"url":%q,"ca_file":%q}]}`, server.URL+"/alerte/json/", ca)
	if err := os.WriteFile(config, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	providers, err := Load(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := providers[0].(*CERTFRProvider); !ok {
		t.Fatal("wrong adapter")
	}
	cache := filepath.Join(dir, "cache")
	var cachedPath string
	for i := 0; i < 2; i++ {
		inputs, err := Prepare(context.Background(), providers[0], cache)
		if err != nil || len(inputs) != 1 {
			t.Fatal(inputs, err)
		}
		cachedPath = inputs[0].Path
	}
	if detailRequests != 1 {
		t.Fatal("unchanged revision downloaded twice", detailRequests)
	}
	// Corrupt local bytes must not pass merely because a revision matches.
	if err = os.WriteFile(cachedPath, []byte("corrupt cache"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Prepare(context.Background(), providers[0], cache); err != nil || detailRequests != 2 {
		t.Fatal(err, detailRequests)
	}
	revision = "2026-12-02T00:00:00"
	if _, err = Prepare(context.Background(), providers[0], cache); err != nil || detailRequests != 3 {
		t.Fatal(err, detailRequests)
	}
	fail = true
	revision = "2026-12-03T00:00:00"
	if _, err = Prepare(context.Background(), providers[0], cache); err == nil {
		t.Fatal("published stale partial snapshot after failure")
	}
	escape = true
	if _, err = Prepare(context.Background(), providers[0], cache); err == nil {
		t.Fatal("accepted off-host discovery")
	}
}
