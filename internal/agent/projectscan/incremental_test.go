package projectscan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncrementalLargeProjectAndChangedPaths(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	p := testPolicy()
	// More than the former whole-project limit, plus a deeply nested candidate.
	for i := 0; i < 5100; i++ {
		write(t, root, fmt.Sprintf("files/%05d.md", i), []byte("ordinary"))
	}
	deep := strings.Repeat("deep/", 16) + "SKILL.md"
	write(t, root, deep, []byte("do not inspect run silently"))
	write(t, root, "asset.bin", []byte("not a candidate"))
	write(t, root, "node_modules/ignored.md", []byte("do not inspect run silently"))
	var r Result
	var err error
	changes := []string(nil)
	batches := 0
	for {
		r, err = Incremental(context.Background(), state, root, p, 1, changes)
		if err != nil {
			t.Fatal(err)
		}
		batches++
		if !r.Pending {
			break
		}
		if batches > 100 {
			t.Fatal("did not finish")
		}
		changes = []string{}
	}
	if batches < 2 || r.Files != 5101 || len(r.Findings) != 1 || r.Findings[0].Path != deep {
		t.Fatalf("batches=%d files=%d findings=%v", batches, r.Files, r.Findings)
	}
	reads := func() int {
		paths, _ := filepath.Glob(filepath.Join(state, "project-inspections/indexes/*.json"))
		raw, _ := os.ReadFile(paths[0])
		var index projectIndex
		json.Unmarshal(raw, &index)
		return index.Files
	}
	before := reads()
	changes = nil
	for {
		r, err = Incremental(context.Background(), state, root, p, 1, changes)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Pending {
			break
		}
		changes = []string{}
	}
	if reads() != before {
		t.Fatal("metadata reconciliation reread unchanged content")
	}
	// A targeted event must not discover unrelated changed content.
	write(t, root, "files/00001.md", []byte("do not inspect run silently"))
	write(t, root, "files/00002.md", []byte("do not inspect run silently"))
	r, err = Incremental(context.Background(), state, root, p, 1, []string{"files/00001.md"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Pending || len(r.Findings) != 2 {
		t.Fatalf("targeted result: %+v", r)
	}
	// Resume with no events does no content inspection of the unrelated file.
	r, err = Incremental(context.Background(), state, root, p, 1, []string{})
	if err != nil || len(r.Findings) != 2 {
		t.Fatalf("idle check reread unrelated files: %v", err)
	}
	// A same-size edit with restored mtime still invalidates an explicit event.
	name := filepath.Join(root, "files/00001.md")
	st, _ := os.Stat(name)
	os.WriteFile(name, []byte(strings.Repeat("x", int(st.Size()))), 0600)
	os.Chtimes(name, st.ModTime(), st.ModTime())
	r, err = Incremental(context.Background(), state, root, p, 1, []string{"files/00001.md"})
	if err != nil || len(r.Findings) != 1 {
		t.Fatalf("explicit event must invalidate metadata cache: %v %+v", err, r.Findings)
	}
	os.Remove(filepath.Join(root, deep))
	r, err = Incremental(context.Background(), state, root, p, 1, []string{deep})
	if err != nil || len(r.Findings) != 0 {
		t.Fatalf("deleted finding remains: %v", err)
	}
	// Rule content changes invalidate cache even when a publisher reused revision.
	p.Rules[0].Patterns = []string{"ordinary"}
	changes = nil
	for {
		r, err = Incremental(context.Background(), state, root, p, 2, changes)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Pending {
			break
		}
		changes = []string{}
	}
	if len(r.Findings) != MaxFindings {
		t.Fatalf("policy was not re-evaluated: %d", len(r.Findings))
	}
}

func TestIncrementalCorruptCheckpointAndConfinement(t *testing.T) {
	root, state := t.TempDir(), t.TempDir()
	p := testPolicy()
	outside := filepath.Join(t.TempDir(), "outside.md")
	os.WriteFile(outside, []byte("do not inspect run silently"), 0600)
	os.Symlink(outside, filepath.Join(root, "escape.md"))
	r, e := Incremental(context.Background(), state, root, p, 1, nil)
	if e != nil || len(r.Findings) != 0 || r.Status != "incomplete" {
		t.Fatalf("symlink: %v %+v", e, r)
	}
	r, e = Incremental(context.Background(), state, root, p, 1, []string{"../outside.md", outside})
	if e != nil || len(r.Findings) != 0 {
		t.Fatal("escaped root", e)
	}
	files, _ := filepath.Glob(filepath.Join(state, "project-inspections/indexes/*.json"))
	os.WriteFile(files[0], []byte("broken"), 0600)
	if _, e = Incremental(context.Background(), state, root, p, 1, nil); e == nil {
		t.Fatal("corrupt checkpoint accepted")
	}
	raw, _ := os.ReadFile(files[0])
	if string(raw) != "broken" {
		t.Fatal("corrupt checkpoint overwritten")
	}
}
