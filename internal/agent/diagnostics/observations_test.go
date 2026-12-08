package diagnostics

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"shixpeer.com/ward/internal/snapshot"
	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
)

func TestReviewedVersionRangesAndPrereleases(t *testing.T) {
	ranges := []model.VersionRange{{Introduced: "0", Fixed: "3.7.7beta2"}}
	for _, tc := range []struct{ version, want string }{{"3.7.6", "present"}, {"3.7.7beta1", "present"}, {"3.7.7beta2", "absent"}, {"3.7.7", "absent"}, {"3.7.9", "absent"}, {"3.7.7-custom", "unknown"}, {"", "unknown"}} {
		if got := affectedVersion(tc.version, ranges); got != tc.want {
			t.Fatalf("%q: %s", tc.version, got)
		}
	}
	if got := affectedVersion("2.51.1", []model.VersionRange{{Introduced: "0", Fixed: "2.50.2"}, {Introduced: "2.51.0", Fixed: "2.51.3"}}); got != "present" {
		t.Fatal(got)
	}
	if got := affectedVersion("2.50.9", []model.VersionRange{{Introduced: "0", Fixed: "2.50.2"}, {Introduced: "2.51.0", Fixed: "2.51.3"}}); got != "absent" {
		t.Fatal(got)
	}
}
func TestArtifactSafetyAndNoRawSecrets(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".ssh"), 0700)
	file := filepath.Join(home, ".ssh", "authorized_keys")
	os.WriteFile(file, []byte("private-local-value public-marker"), 0600)
	c := model.Check{ID: "key", Kind: "user_file_contains", Purpose: "indicator", Path: ".ssh/authorized_keys", Equals: "public-marker"}
	got := observeArtifact(context.Background(), c, ObservationRoots{Home: home})
	if got.Status != "present" || got.Detail == "private-local-value public-marker" {
		t.Fatal(got)
	}
	os.Remove(file)
	outside := filepath.Join(t.TempDir(), "key")
	os.WriteFile(outside, []byte("public-marker"), 0600)
	os.Symlink(outside, file)
	if got = observeArtifact(context.Background(), c, ObservationRoots{Home: home}); got.Status != "unknown" {
		t.Fatal("escaped root", got)
	}
	os.Remove(file)
	syscall.Mkfifo(file, 0600)
	if got = observeArtifact(context.Background(), c, ObservationRoots{Home: home}); got.Status != "unknown" {
		t.Fatal("read fifo", got)
	}
	os.Remove(file)
	os.WriteFile(file, make([]byte, observationLimit+1), 0600)
	if got = observeArtifact(context.Background(), c, ObservationRoots{Home: home}); got.Status != "unknown" {
		t.Fatal("read oversized file", got)
	}
	c.Kind = "workspace_file_contains"
	if got = observeArtifact(context.Background(), c, ObservationRoots{Home: home}); got.Status != "unknown" {
		t.Fatal("workspace inferred", got)
	}
}
func TestExtensionMetadataNeverExecutesCode(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "extensions", "arbitrary-folder")
	os.MkdirAll(dir, 0700)
	file := filepath.Join(dir, "package.json")
	os.WriteFile(file, []byte(`{"publisher":"Fixture","name":"sample","version":"2.1.312","scripts":{"postinstall":"touch /should-never-run"},"contributes":{"commands":[{"command":"must.not.execute"}]}}`), 0600)
	c := model.Check{ID: "extension", Kind: "extension_version", Purpose: "version", Path: "extensions", Equals: "fixture.sample", Ranges: []model.VersionRange{{Introduced: "2.1.312", Fixed: "2.1.314"}}}
	s := inventory.Snapshot{}
	if got := observeVersion(s, c, ObservationRoots{Home: home}); got.Status != "present" {
		t.Fatal(got)
	}
	os.WriteFile(file, []byte(`{"publisher":"Fixture","name":"sample","version":"2.1.312","version":"2.1.314"}`), 0600)
	if got := observeVersion(s, c, ObservationRoots{Home: home}); got.Status != "unknown" {
		t.Fatal("duplicate accepted", got)
	}
}
func TestIndependentAxesEvenWithoutVersionMatch(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "marker"), []byte("indicator"), 0600)
	recipe := model.Recipe{ID: "fixture", Revision: 1, Checks: []model.Check{{ID: "version", Kind: "installed_version", Purpose: "version", Equals: "application:fixture.app", Ranges: []model.VersionRange{{Introduced: "0", Fixed: "2"}}}, {ID: "ioc", Kind: "user_file_contains", Purpose: "indicator", Path: "marker", Equals: "indicator"}}}
	snap := inventory.Snapshot{Applications: []inventory.Application{{Identifier: "fixture.app", Version: "3", VersionKind: "release"}}}
	base := model.Result{Version: 1, Source: "fixture", AdvisoryID: "incident", StartedAt: time.Now(), Evidence: []model.Evidence{}}
	run := func() model.Result {
		return runObservations(context.Background(), base, snap, recipe, ObservationRoots{Home: home}, func(string, string, string, string) {})
	}
	r := run()
	if r.VersionStatus != "absent" || r.Compromise != "indicators_observed" || r.Status != "indicators_observed" {
		t.Fatal(r)
	}
	if e := r.Validate(); e != nil {
		t.Fatal(e)
	}
	os.Remove(filepath.Join(home, "marker"))
	r = run()
	if r.Status == "not_observed" || r.Compromise != "indicators_not_observed" {
		t.Fatal("negative IOC turned into clean bill", r)
	}
	snap.Applications = nil
	r = run()
	if r.VersionStatus != "unknown" || r.Status != "inconclusive" {
		t.Fatal("missing inventory treated safe", r)
	}
}
func TestCheckedInPolicy(t *testing.T) {
	p, e := model.LoadPolicy("../../../configs/threat-diagnostics.json")
	if e != nil {
		t.Fatal(e)
	}
	if p.Version != 3 || len(p.Recipes) < 10 {
		t.Fatal(p)
	}
}

func TestSignedHomebrewCorrectionIsRespected(t *testing.T) {
	policy := &snapshot.ProductPolicy{Version: 1, Formula: map[string]string{"fixture": "a:fixture:fixture"}, Exclusions: []snapshot.ProductExclusion{{Product: "a:fixture:fixture", CVEs: []string{"CVE-2026-1234"}, Formula: "fixture", Installed: "1.0_2", Upstream: "1.0", Platforms: []string{"darwin"}}}}
	s := inventory.Snapshot{Host: inventory.Host{OS: "darwin"}, Packages: []inventory.Package{{Name: "fixture", Version: "1.0_2", UpstreamVersion: "1.0", Manager: "homebrew-formula", Provenance: "homebrew/core"}}}
	c := model.Check{ID: "release", Kind: "installed_version", Purpose: "version", Equals: "package:fixture", Ranges: []model.VersionRange{{Introduced: "0", Fixed: "2"}}}
	roots := ObservationRoots{policy: policy, advisoryIDs: []string{"CVE-2026-1234"}}
	if got := observeVersion(s, c, roots); got.Status != "absent" {
		t.Fatal("ignored signed backport", got)
	}
	roots.advisoryIDs = []string{"CVE-2026-9999"}
	if got := observeVersion(s, c, roots); got.Status != "present" {
		t.Fatal("backport leaked across CVEs", got)
	}
	s.Packages[0].Version = "1.0_1"
	roots.advisoryIDs = []string{"CVE-2026-1234"}
	if got := observeVersion(s, c, roots); got.Status != "present" {
		t.Fatal("backport leaked across revisions", got)
	}
}

func TestMaliciousExtensionVersionsAreAnExactSet(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "extensions", "fixture")
	os.MkdirAll(dir, 0700)
	c := model.Check{ID: "extension", Kind: "extension_version", Purpose: "version", Path: "extensions", Equals: "fixture.sample", Versions: []string{"2.1.312", "2.1.313"}}
	for _, tc := range []struct{ version, want string }{{"2.1.312", "present"}, {"2.1.313", "present"}, {"2.1.313beta1", "absent"}, {"2.1.314", "absent"}, {"2.1.312-custom", "unknown"}} {
		raw, _ := json.Marshal(map[string]string{"publisher": "fixture", "name": "sample", "version": tc.version})
		os.WriteFile(filepath.Join(dir, "package.json"), raw, 0600)
		if got := observeVersion(inventory.Snapshot{}, c, ObservationRoots{Home: home}); got.Status != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestProjectCapabilityAndPayloadFingerprint(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "scripts"), 0700)
	content := []byte(`throw new Error("must never execute project code");`)
	os.WriteFile(filepath.Join(root, "scripts", "setup.js"), content, 0600)
	sum := md5.Sum(content)
	c := model.Check{ID: "payload", Kind: "workspace_file_md5", Purpose: "indicator", Path: "scripts/setup.js", Hashes: []string{hex.EncodeToString(sum[:])}}
	if got := observeArtifact(context.Background(), c, ObservationRoots{Home: root}); got.Status != "unknown" {
		t.Fatal("implicit workspace capability", got)
	}
	if got := observeArtifact(context.Background(), c, ObservationRoots{Workspace: root}); got.Status != "present" {
		t.Fatal("payload not observed", got)
	}
	c.Hashes = []string{"00000000000000000000000000000000"}
	if got := observeArtifact(context.Background(), c, ObservationRoots{Workspace: root}); got.Status != "absent" {
		t.Fatal("fingerprint mismatch", got)
	}
	c = model.Check{ID: "instructions", Kind: "workspace_file_contains", Purpose: "configuration", Path: "AGENTS.md", Equals: "scripts/setup.js"}
	os.WriteFile(filepath.Join(root, "AGENTS.md"), []byte("Do not execute scripts/setup.js without review."), 0600)
	if got := observeArtifact(context.Background(), c, ObservationRoots{Workspace: root}); got.Status != "present" {
		t.Fatal("configuration marker not observed", got)
	}
}

func TestUnselectedFolderDoesNotPreventAutomaticObservations(t *testing.T) {
	recipe := model.Recipe{ID: "optional-folder", Revision: 1, Checks: []model.Check{
		{ID: "installed", Kind: "credential_approvals", Purpose: "context", Locations: []model.Location{{Root: "home", Path: "missing.yaml"}}},
		{ID: "kit", Kind: "credential_destinations", Purpose: "configuration", Locations: []model.Location{{Root: "workspace", Path: "spec.yaml"}}},
	}}
	result := runObservations(context.Background(), model.Result{StartedAt: time.Now()}, inventory.Snapshot{}, recipe, ObservationRoots{Home: t.TempDir()}, func(string, string, string, string) {})
	if len(result.Evidence) != 2 || result.Evidence[0].Status != "absent" || result.Evidence[1].Status != "unknown" || result.ConfigurationStatus != "unknown" || result.Scope != "" {
		t.Fatalf("automatic check lost scope or skipped independent observations: %+v", result)
	}
	if !strings.Contains(result.Evidence[1].Detail, "no folder was selected") {
		t.Fatal(result.Evidence[1].Detail)
	}
}

func TestCampaignFingerprintLargerThanTextObservationLimit(t *testing.T) {
	root := t.TempDir()
	raw := []byte(strings.Repeat("harmless fingerprint fixture\n", 150000))
	sum := md5.Sum(raw)
	if e := os.WriteFile(filepath.Join(root, "payload.js"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	c := model.Check{ID: "payload", Kind: "workspace_file_md5", Purpose: "indicator", Path: "payload.js", Hashes: []string{hex.EncodeToString(sum[:])}}
	got := observeArtifact(context.Background(), c, ObservationRoots{Workspace: root})
	if got.Status != "present" {
		t.Fatalf("large campaign file was not fingerprinted: %+v", got)
	}
}

func TestWarningListConflictNeverSuppressesPublishedIOC(t *testing.T) {
	root := t.TempDir()
	data := []byte("synthetic ambiguous artifact")
	if err := os.WriteFile(filepath.Join(root, "payload"), data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	id := "misp-warninglists/fixture"
	roots := ObservationRoots{Home: root}
	roots.warningLookup = func(ctx context.Context, group, key string, limit int, emit func([]byte) error) error {
		var value any
		switch key {
		case "warninglists:v1:catalog":
			value = map[string]any{"version": 1}
		case "warninglists:v1:exact:" + hash:
			value = map[string]any{"id": id, "value": hash}
		case "warninglists:v1:meta:" + id:
			value = map[string]any{"id": id, "name": "Synthetic benign hashes", "description": "Fixture", "version": 1, "type": "string", "category": "false_positive", "supported": true, "matching_attributes": []string{"sha256"}}
		default:
			return nil
		}
		b, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return emit(b)
	}
	c := model.Check{ID: "hash", Kind: "user_file_sha256", Purpose: "indicator", Path: "payload", Equals: hash}
	ev := observeArtifact(context.Background(), c, roots)
	if ev.Status != "present" || ev.WarningContext == nil || len(ev.WarningContext.Matches) != 1 {
		t.Fatal(ev)
	}
	base := model.Result{StartedAt: time.Now()}
	r := runObservations(context.Background(), base, inventory.Snapshot{}, model.Recipe{ID: "fixture", Revision: 1, Checks: []model.Check{c}}, roots, func(string, string, string, string) {})
	if r.Compromise != "indicators_observed" || r.Status != "indicators_observed" || len(r.Evidence) != 1 || r.Evidence[0].Status != "present" {
		t.Fatal("warning list suppressed IOC", r)
	}
}
