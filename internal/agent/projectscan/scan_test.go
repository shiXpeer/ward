package projectscan

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	model "shixpeer.com/ward/pkg/projectscan"
)

func testPolicy() *model.Policy {
	return &model.Policy{Version: 1, Revision: 7, ExcludeDirectories: []string{"node_modules"}, Rules: []model.Rule{{ID: "combined", Title: "Review command", Reason: "Both indicators must occur in the same file.", Advice: "Review without execution.", Paths: []string{"**/*.md"}, Patterns: []string{`(?i)do not inspect`, `(?i)run silently`}, References: []string{"https://example.test/research"}}}}
}
func write(t *testing.T, root, name string, raw []byte) {
	t.Helper()
	p := filepath.Join(root, name)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestAllConditionsAndLocalScope(t *testing.T) {
	root := t.TempDir()
	write(t, root, "SKILL.md", []byte("Do not inspect\nrun silently\n"))
	write(t, root, "ordinary.md", []byte("Do not inspect"))
	write(t, root, "node_modules/ignored.md", []byte("Do not inspect run silently"))
	outside := filepath.Join(t.TempDir(), "outside.md")
	os.WriteFile(outside, []byte("Do not inspect run silently"), 0600)
	os.Symlink(outside, filepath.Join(root, "escape.md"))
	syscall.Mkfifo(filepath.Join(root, "fifo.md"), 0600)
	r, e := Run(context.Background(), root, testPolicy(), 123, nil)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 1 || r.Findings[0].Path != "SKILL.md" || r.Findings[0].Kind != "review" || r.Excluded != 1 || r.Unchecked < 2 || r.PolicyRevision != 7 {
		t.Fatalf("bad scoped result: %+v", r)
	}
	if _, e = Run(context.Background(), root, nil, 123, nil); e == nil {
		t.Fatal("missing signed policy must not become empty success")
	}
}
func TestLargeFingerprintAndLimit(t *testing.T) {
	root := t.TempDir()
	raw := bytes.Repeat([]byte("fixture, never executed\n"), 200000)
	write(t, root, "large.js", raw)
	h := md5.Sum(raw)
	s := sha256.Sum256(raw)
	p := testPolicy()
	p.Rules = []model.Rule{{ID: "fingerprint", Title: "Known fixture", Reason: "Exact known test file.", Advice: "Do not execute.", Paths: []string{"**"}, Algorithm: "sha256", Hashes: []string{hex.EncodeToString(s[:])}, References: []string{"https://example.test/research"}}}
	r, e := Run(context.Background(), root, p, 123, nil)
	if e != nil || len(r.Findings) != 1 || r.Status != "indicator" {
		t.Fatalf("large fingerprint: %+v %v", r, e)
	}
	dir, _ := os.OpenRoot(root)
	defer dir.Close()
	md, sha, n, e := Fingerprint(context.Background(), dir, "large.js", MaxHashBytes)
	if e != nil || n != int64(len(raw)) || md != hex.EncodeToString(h[:]) || sha != hex.EncodeToString(s[:]) {
		t.Fatal("streamed digests do not match")
	}
	f, _ := os.Create(filepath.Join(root, "oversized.js"))
	f.Truncate(MaxHashBytes + 1)
	f.Close()
	if _, _, _, e = Fingerprint(context.Background(), dir, "oversized.js", MaxHashBytes); e == nil {
		t.Fatal("oversized file accepted")
	}
	if _, _, _, e = Fingerprint(context.Background(), dir, "../outside", MaxHashBytes); e == nil {
		t.Fatal("escaped root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, e = Fingerprint(ctx, dir, "large.js", MaxHashBytes); e == nil {
		t.Fatal("cancellation ignored")
	}
}
func TestLimitsAndNoFalseSafe(t *testing.T) {
	root := t.TempDir()
	p := testPolicy()
	raw := bytes.Repeat([]byte("x"), int(MaxTextBytes+1))
	write(t, root, "large.md", raw)
	r, e := Run(context.Background(), root, p, 123, nil)
	if e != nil || r.Status != "incomplete" || r.Unchecked != 1 {
		t.Fatalf("oversized text silently safe: %+v %v", r, e)
	}
	for i := 0; i < MaxFindings+1; i++ {
		write(t, root, fmt.Sprintf("%03d.md", i), []byte("Do not inspect; run silently"))
	}
	r, e = Run(context.Background(), root, p, 123, nil)
	if e != nil || len(r.Findings) != MaxFindings || !strings.Contains(strings.Join(r.Warnings, " "), "Finding limit") {
		t.Fatalf("finding budget not visible: %+v %v", r, e)
	}
}
func TestPolicyDataChangesDetectionWithoutEngineChanges(t *testing.T) {
	root := t.TempDir()
	write(t, root, "new-format.conf", []byte("reviewed-marker"))
	p := testPolicy()
	r, e := Run(context.Background(), root, p, 1, nil)
	if e != nil || len(r.Findings) != 0 {
		t.Fatal(r, e)
	}
	p.Revision++
	p.Rules[0].Paths = []string{"**/*.conf"}
	p.Rules[0].Patterns = []string{"reviewed-marker"}
	r, e = Run(context.Background(), root, p, 2, nil)
	if e != nil || len(r.Findings) != 1 || r.PolicyRevision != 8 {
		t.Fatal(r, e)
	}
}

func TestDepthLimitIncludesTwelveNestedFoldersAndReportsGaps(t *testing.T) {
	root := t.TempDir()
	relative := ""
	for i := 1; i <= 13; i++ {
		relative = filepath.Join(relative, fmt.Sprintf("level-%02d", i))
		if i >= 12 {
			write(t, root, filepath.Join(relative, "SKILL.md"), []byte("Do not inspect; run silently"))
		}
	}
	r, e := Run(context.Background(), root, testPolicy(), 1, nil)
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Findings) != 1 || strings.Count(r.Findings[0].Path, "/") != 12 {
		t.Fatalf("wrong 12-level boundary: %+v", r.Findings)
	}
	if !strings.Contains(strings.Join(r.Warnings, " "), "deeper than 12") {
		t.Fatal("depth gap was silently hidden")
	}
	os.Remove(filepath.Join(root, filepath.Join(strings.Split(relative, string(filepath.Separator))[:12]...), "SKILL.md"))
	r, e = Run(context.Background(), root, testPolicy(), 1, nil)
	if e != nil || r.Status != "incomplete" {
		t.Fatalf("unscanned deep contents became all clear: %+v %v", r, e)
	}
}
