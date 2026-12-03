package exporter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"shixpeer.com/ward/internal/beacon/catalog"
	"shixpeer.com/ward/internal/compactdb"
	"shixpeer.com/ward/internal/snapshot"
	"shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/projectscan"
	"testing"
	"time"
)

func TestSignedThreatCatalogPreservesIdentityAndRejectsTamper(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	builder, err := compactdb.NewBuilder(filepath.Join(dir, "spool"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []compactdb.Row{
		{Source: "vendor", ID: "VENDOR-1", Aliases: []string{"CVE-2026-1234"}, Severity: "CRITICAL", Summary: "Fixture advisory", Modified: "2026-12-01T00:00:00Z", References: []string{"https://example.test/advisory", "http://example.test/unsafe"}},
		{Source: "other", ID: "CVE-2026-1234", Severity: "CRITICAL", Summary: "Distinct evidence", Modified: "2026-12-01T00:00:00Z"},
		{Source: "vendor", ID: "WITHDRAWN", Severity: "CRITICAL", Withdrawn: true},
		{Source: "vendor", ID: "LOW", Severity: "LOW"},
	} {
		raw, _ := json.Marshal(r)
		if err := builder.Put("v", r.ID, raw); err != nil {
			t.Fatal(err)
		}
	}
	buckets, err := builder.Finish(ctx, filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	s := catalog.Summary{Profile: compactdb.All, Generation: snapshot.Digest([]byte("fixture")), Buckets: buckets, Sources: []catalog.SourceStatus{{ID: "fixture", Advisories: 4, CheckedAt: time.Now()}}}
	now := time.Now()
	out := filepath.Join(dir, "public")
	m, err := Export(ctx, out, s, key, "", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Threats == nil || len(m.Threats.Items) != 2 {
		t.Fatalf("wrong feed: %+v", m.Threats)
	}
	for _, item := range m.Threats.Items {
		if item.Source == "vendor" && len(item.References) != 1 {
			t.Fatal("unsafe link retained")
		}
	}
	raw, err := os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := snapshot.Verify(raw, pub, now)
	if err != nil || len(verified.Threats.Items) != 2 {
		t.Fatal("signed feed missing", err)
	}
	if _, err = snapshot.Verify(raw, pub, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired feed accepted")
	}
	var env snapshot.Envelope
	json.Unmarshal(raw, &env)
	var changed snapshot.Manifest
	json.Unmarshal(env.Payload, &changed)
	changed.Threats.Items[0].Summary = "forged"
	env.Payload, _ = json.Marshal(changed)
	forged, _ := json.Marshal(env)
	if _, err = snapshot.Verify(forged, pub, now); err == nil {
		t.Fatal("modified feed accepted")
	}
	// Older publications remain supported without pretending a feed exists.
	m.Threats = nil
	legacy, _ := snapshot.Sign(m, key)
	got, err := snapshot.Verify(legacy, pub, now)
	if err != nil || got.Threats != nil {
		t.Fatal("legacy publication rejected", err)
	}
	editorial := &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []snapshot.ThreatItem{{
		Source: "incident-source", ID: "incident-one", Headline: "A clear breach headline", Dek: "A brief explanation", Summary: "Source-backed context", Kind: "breach", Publisher: "Fixture newsroom", Published: "2026-12-01T00:00:00Z", References: []string{"https://example.test/incident"},
	}}}
	_, err = ExportWithNews(ctx, out, s, key, "", time.Hour, now.Add(time.Second), editorial, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(filepath.Join(out, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	verified, err = snapshot.Verify(raw, pub, now.Add(time.Second))
	if err != nil || len(verified.Threats.Items) != 1 || verified.Threats.Items[0].Headline != "A clear breach headline" {
		t.Fatal("news must replace CVE selection within authenticated publication", err)
	}
	json.Unmarshal(raw, &env)
	json.Unmarshal(env.Payload, &changed)
	changed.Threats.Items[0].Headline = "Forged headline"
	env.Payload, _ = json.Marshal(changed)
	forged, _ = json.Marshal(env)
	if _, err = snapshot.Verify(forged, pub, now.Add(time.Second)); err == nil {
		t.Fatal("unsigned news rewrite accepted")
	}

	before := verified
	updated, err := RefreshNews(ctx, out, key, now.Add(2*time.Second), editorial)
	if err != nil || updated.Revision <= before.Revision || !updated.CreatedAt.Equal(before.CreatedAt) || !updated.ExpiresAt.Equal(before.ExpiresAt) || updated.Generation != before.Generation {
		t.Fatal("news refresh changed database lifetime", err)
	}
	a, _ := json.Marshal(before.Objects)
	b, _ := json.Marshal(updated.Objects)
	c, _ := json.Marshal(before.Sources)
	d, _ := json.Marshal(updated.Sources)
	if string(a) != string(b) || string(c) != string(d) {
		t.Fatal("news refresh changed database evidence")
	}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	if _, err = RefreshNews(ctx, out, wrong, now.Add(3*time.Second), editorial); err == nil {
		t.Fatal("news accepted wrong signing identity")
	}
	if _, err = RefreshNews(ctx, out, key, now.Add(2*time.Hour), editorial); err == nil {
		t.Fatal("news revived expired rules")
	}
	if _, err = RefreshNews(ctx, out, key, now.Add(3*time.Second), nil); err == nil {
		t.Fatal("missing news treated as healthy")
	}

}

func TestExtendedDiagnosticsDoNotReplaceLegacyPolicy(t *testing.T) {
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	policy, e := diagnostics.LoadPolicy("../../../configs/threat-diagnostics.json")
	if e != nil {
		t.Fatal(e)
	}
	s := catalog.Summary{Profile: compactdb.All, Generation: snapshot.Digest([]byte("fixture-v2")), Sources: []compactdb.SourceStatus{{ID: "fixture", CheckedAt: now}}}
	out := t.TempDir()
	builder, e := compactdb.NewBuilder(filepath.Join(out, "spool"))
	if e != nil {
		t.Fatal(e)
	}
	if e = builder.Put("v", "fixture", []byte(`{"source":"fixture","id":"fixture"}`)); e != nil {
		t.Fatal(e)
	}
	s.Buckets, e = builder.Finish(context.Background(), filepath.Join(out, "db"))
	if e != nil {
		t.Fatal(e)
	}
	m, e := Export(context.Background(), out, s, key, "", time.Hour, now, policy)
	if e != nil {
		t.Fatal(e)
	}
	if m.Diagnostics == nil || m.Diagnostics.Version != 1 || len(m.Diagnostics.Recipes) != 2 || m.DiagnosticsV2 == nil || m.DiagnosticsV2.Version != 2 || m.DiagnosticsV3 == nil || m.DiagnosticsV3.Version != 3 {
		t.Fatal("legacy contract replaced")
	}
	raw, e := os.ReadFile(filepath.Join(out, "manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	verified, e := snapshot.Verify(raw, pub, now)
	if e != nil || len(verified.DiagnosticsV2.Recipes) == 0 {
		t.Fatal("extended policy lost", e)
	}
	// The old JSON shape ignores the additive field and still has valid v1 operations.
	var env snapshot.Envelope
	json.Unmarshal(raw, &env)
	var legacy struct {
		Diagnostics *diagnostics.Policy `json:"diagnostics"`
	}
	json.Unmarshal(env.Payload, &legacy)
	if legacy.Diagnostics.Version != 1 || legacy.Diagnostics.Validate() != nil {
		t.Fatal("legacy policy broken")
	}
}

func TestSignedProjectRulesAreSeparateFromNewsAndDiagnostics(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	builder, e := compactdb.NewBuilder(filepath.Join(dir, "spool"))
	if e != nil {
		t.Fatal(e)
	}
	row, _ := json.Marshal(compactdb.Row{Source: "fixture", ID: "RULE-1", Summary: "fixture"})
	if e = builder.Put("v", "RULE-1", row); e != nil {
		t.Fatal(e)
	}
	buckets, e := builder.Finish(ctx, filepath.Join(dir, "db"))
	if e != nil {
		t.Fatal(e)
	}
	summary := catalog.Summary{Profile: compactdb.All, Generation: snapshot.Digest([]byte("fixture")), Buckets: buckets, Sources: []catalog.SourceStatus{{ID: "fixture", Advisories: 1, CheckedAt: time.Now()}}}
	policy, e := projectscan.Load("../../../configs/project-inspection.json")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	out := filepath.Join(dir, "public")
	_, e = ExportWithNews(ctx, out, summary, key, "", time.Hour, now, nil, nil, policy)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(out, "manifest.json"))
	if e != nil {
		t.Fatal(e)
	}
	m, e := snapshot.Verify(raw, pub, now)
	if e != nil || m.ProjectInspection == nil || len(m.ProjectInspection.Rules) != len(policy.Rules) {
		t.Fatal("rules not preserved in signed publication", e)
	}
	var env snapshot.Envelope
	json.Unmarshal(raw, &env)
	env.Payload = bytes.Replace(env.Payload, []byte(`"project_inspection_v1":{"version":1`), []byte(`"project_inspection_v1":{"version":2`), 1)
	tampered, _ := json.Marshal(env)
	if _, e = snapshot.Verify(tampered, pub, now); e == nil {
		t.Fatal("tampered rules accepted")
	}
	m.ProjectInspection.Version = 99
	resigned, e := snapshot.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = snapshot.Verify(resigned, pub, now); e == nil {
		t.Fatal("unknown project rule version accepted")
	}
}
