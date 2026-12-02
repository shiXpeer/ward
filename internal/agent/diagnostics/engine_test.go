package diagnostics

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"shixpeer.com/ward/internal/agent/database"
	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/compactdb"
	"shixpeer.com/ward/internal/snapshot"
	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
	"shixpeer.com/ward/pkg/vuln"
	"testing"
	"time"
)

func fixture(t *testing.T, recipe bool) *database.Reader {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	builder, e := compactdb.NewBuilder(filepath.Join(dir, "spool"))
	if e != nil {
		t.Fatal(e)
	}
	row := compactdb.Row{Source: "vendor", ID: "CVE-2026-1234", Ecosystem: "Debian:bookworm", Package: "fixture", Ranges: []vuln.Range{{Type: "ECOSYSTEM", Events: []vuln.RangeEvent{{Introduced: "0"}, {Fixed: "2"}}}}}
	raw, _ := json.Marshal(row)
	if e = builder.Put("p", compactdb.PackageKey(row.Ecosystem, row.Package), raw); e != nil {
		t.Fatal(e)
	}
	buckets, e := builder.Finish(ctx, filepath.Join(dir, "compiled"))
	if e != nil {
		t.Fatal(e)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	m := snapshot.Manifest{Version: 3, Format: 3, Revision: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Profile: compactdb.All, Generation: snapshot.Digest([]byte("fixture")), Sources: []compactdb.SourceStatus{{ID: "vendor", CheckedAt: now}}}
	if recipe {
		m.Diagnostics = &model.Policy{Version: 1, Recipes: []model.Recipe{{ID: "fixture-condition", Revision: 1, Source: "vendor", AdvisoryIDs: []string{row.ID}, Platforms: []string{"linux"}, Summary: "Fixture architecture condition", Checks: []model.Check{{ID: "architecture", Kind: "host_architecture", Equals: "x86_64"}}}}}
	}
	for _, bucket := range buckets {
		b, e := os.ReadFile(bucket.Path)
		if e != nil {
			t.Fatal(e)
		}
		sum := snapshot.Digest(b)
		if e = atomicfile.Write(filepath.Join(dir, "objects", sum+".wdb"), b, 0600); e != nil {
			t.Fatal(e)
		}
		m.Objects = append(m.Objects, snapshot.Object{Slot: bucket.Slot, SHA256: sum, Bytes: int64(len(b)), Rows: bucket.Rows})
	}
	env, e := snapshot.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = atomicfile.JSON(filepath.Join(dir, "current.json"), struct {
		Envelope []byte `json:"envelope"`
		Key      []byte `json:"key"`
	}{env, pub}); e != nil {
		t.Fatal(e)
	}
	reader, e := database.OpenReader(ctx, dir, pub)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(reader.Close)
	return reader
}
func inventoryFor(architecture, version string) inventory.Snapshot {
	return inventory.Snapshot{FormatVersion: 1, CollectedAt: time.Now(), Collector: "fixture", CollectorVersion: "1", Host: inventory.Host{OS: "linux", Architecture: architecture, Release: map[string]string{"ID": "debian", "VERSION_CODENAME": "bookworm"}}, Packages: []inventory.Package{{Name: "fixture", Version: version, Manager: "dpkg", SourceName: "fixture", SourceVersion: version}}, Coverage: []inventory.Note{}}
}
func TestFreshCheckAndSignedConditions(t *testing.T) {
	for _, tc := range []struct {
		recipe                bool
		arch, version, status string
	}{{false, "x86_64", "1", "needs_review"}, {true, "x86_64", "1", "conditions_observed"}, {true, "aarch64", "1", "condition_not_observed"}, {true, "", "1", "inconclusive"}, {true, "x86_64", "2", "inconclusive"}} {
		db := fixture(t, tc.recipe)
		r, e := Run(context.Background(), db, "vendor", "CVE-2026-1234", func(context.Context) (inventory.Snapshot, error) { return inventoryFor(tc.arch, tc.version), nil })
		if e != nil || r.Status != tc.status {
			t.Fatalf("%+v: status=%s error=%v matches=%d", tc, r.Status, e, r.Matches)
		}
		if r.Matches > 0 && (len(r.Components) == 0 || r.Components[0].Version != "1") {
			t.Fatal("fresh component evidence missing")
		}
		if r.Compromise != "not_checked" {
			t.Fatal("invented compromise verdict")
		}
	}
}
func TestBoundedJSONAndUnknowns(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "fixture.json")
	check := model.Check{ID: "setting", Kind: "json_boolean", Path: "/etc/fixture.json", Keys: []string{"feature"}, Equals: "true"}
	for _, tc := range []struct{ data, status string }{{`{"feature":true}`, "present"}, {`{"feature":false}`, "absent"}, {`{}`, "unknown"}, {`{"feature":"true"}`, "unknown"}, {`{"feature":false,"feature":true}`, "unavailable"}, {`{"feature":true`, "unavailable"}} {
		os.WriteFile(file, []byte(tc.data), 0600)
		got := observe(context.Background(), inventory.Snapshot{}, check, root)
		if got.Status != tc.status {
			t.Fatalf("%s: %s", tc.data, got.Status)
		}
	}
	os.Remove(file)
	os.Symlink(filepath.Join(t.TempDir(), "outside.json"), file)
	if got := observe(context.Background(), inventory.Snapshot{}, check, root); got.Status != "unavailable" {
		t.Fatal("followed escaping symlink")
	}
	os.Remove(file)
	os.WriteFile(file, make([]byte, 65537), 0600)
	if got := observe(context.Background(), inventory.Snapshot{}, check, root); got.Status != "unavailable" {
		t.Fatal("read oversized config")
	}
	if os.Getuid() != 0 {
		os.WriteFile(file, []byte(`{"feature":true}`), 0000)
		os.Chmod(file, 0000)
		if got := observe(context.Background(), inventory.Snapshot{}, check, root); got.Status != "unavailable" {
			t.Fatal("permission failure interpreted as absent")
		}
		os.Chmod(file, 0600)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := observe(canceled, inventory.Snapshot{}, check, root); got.Status != "failed" {
		t.Fatal("canceled check did not fail")
	}
	listener := observe(context.Background(), inventory.Snapshot{}, model.Check{ID: "socket", Kind: "listener", Port: 443, Protocol: "tcp"}, root)
	if listener.Status != "unknown" {
		t.Fatal("missing listener interpreted as safe")
	}
}
func TestSavedAttemptAndHistory(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	r := model.Result{Version: 1, Source: "vendor", AdvisoryID: "CVE-2026-1234", StartedAt: now, FinishedAt: now, Status: "failed", Summary: "Interrupted", Evidence: []model.Evidence{}, Compromise: "not_checked"}
	if e := Save(context.Background(), dir, r); e != nil {
		t.Fatal(e)
	}
	r.Status = "needs_review"
	r.FinishedAt = now.Add(time.Second)
	if e := Save(context.Background(), dir, r); e != nil {
		t.Fatal(e)
	}
	history, e := Load(filepath.Join(dir, "diagnostics"))
	if e != nil || len(history) != 1 || history[0].Status != "needs_review" {
		t.Fatal("attempt was not replaced", e)
	}
	st, _ := os.Stat(filepath.Join(dir, "diagnostics", "history.json"))
	if st.Mode().Perm() != 0600 {
		t.Fatal("public history")
	}
	for n := 0; n < 105; n++ {
		r.StartedAt = now.Add(time.Duration(n+2) * time.Second)
		r.FinishedAt = r.StartedAt
		if e := Save(context.Background(), dir, r); e != nil {
			t.Fatal(e)
		}
	}
	history, e = Load(filepath.Join(dir, "diagnostics"))
	if e != nil || len(history) != 100 {
		t.Fatal("unbounded history", e)
	}
	os.WriteFile(filepath.Join(dir, "diagnostics", "history.json"), []byte("broken"), 0600)
	if _, e = Load(filepath.Join(dir, "diagnostics")); e == nil {
		t.Fatal("corrupt history accepted")
	}
}

func TestProgressOnlyCompletesWorkThatRan(t *testing.T) {
	db := fixture(t, true)
	events := []model.Progress{}
	result, e := RunWithProgress(context.Background(), db, "vendor", "CVE-2026-1234", func(context.Context) (inventory.Snapshot, error) { return inventoryFor("aarch64", "1"), nil }, func(p model.Progress) { events = append(events, p) })
	if e != nil || result.Status != "condition_not_observed" {
		t.Fatal(result, e)
	}
	if len(events) != 6 || events[0].ID != "inventory" || events[0].Status != "running" || events[1].Status != "completed" || events[2].ID != "versions" || events[4].Status != "running" || events[5].Status != "absent" {
		t.Fatalf("wrong observation lifecycle: %+v", events)
	}
	events = nil
	_, e = RunWithProgress(context.Background(), db, "vendor", "CVE-2026-1234", func(context.Context) (inventory.Snapshot, error) { return inventory.Snapshot{}, context.Canceled }, func(p model.Progress) { events = append(events, p) })
	if e == nil || len(events) != 1 || events[0].Status != "running" {
		t.Fatal("failed collection must never invent completed stages", events, e)
	}
}
