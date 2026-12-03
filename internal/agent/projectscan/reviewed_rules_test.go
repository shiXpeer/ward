package projectscan

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	model "shixpeer.com/ward/pkg/projectscan"
)

// These inert text fixtures exercise the shipped policy as data. Never execute
// or import their contents; they are not actual malware samples.
func TestReviewedRulesDetectRiskShapesWithoutFlaggingOrdinaryUse(t *testing.T) {
	policy, e := model.Load("../../../configs/project-inspection.json")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile("testdata/reviewed-rules.json")
	if e != nil {
		t.Fatal(e)
	}
	type example struct{ Rule, Path, Text string }
	var cases struct{ Positive, Benign []example }
	if e = json.Unmarshal(raw, &cases); e != nil {
		t.Fatal(e)
	}
	exercised := map[string]bool{}
	for _, c := range cases.Positive {
		t.Run(c.Rule+"/"+c.Path, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.Path, []byte(c.Text))
			got, e := Run(context.Background(), root, policy, 1, nil)
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, f := range got.Findings {
				if f.Kind == "indicator" {
					t.Fatal("inert fixture marked as a known campaign payload")
				}
				if f.RuleID == c.Rule {
					found = true
				}
			}
			if !found {
				t.Fatalf("reviewed rule %s missed its risk fixture: %+v", c.Rule, got.Findings)
			}
		})
		exercised[c.Rule] = true
	}
	for _, r := range policy.Rules {
		if len(r.Patterns) > 0 && !exercised[r.ID] {
			t.Errorf("rule %s has no positive coverage fixture", r.ID)
		}
	}
	for _, c := range cases.Benign {
		t.Run("ordinary/"+c.Path, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, c.Path, []byte(c.Text))
			got, e := Run(context.Background(), root, policy, 1, nil)
			if e != nil {
				t.Fatal(e)
			}
			if len(got.Findings) > 0 || got.Unchecked > 0 {
				t.Fatalf("ordinary functionality flagged: %+v", got)
			}
		})
	}
}
func TestPublishedFingerprintsHaveNoDuplicateOrCleanComparisonEntries(t *testing.T) {
	p, e := model.Load("../../../configs/project-inspection.json")
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		for _, hash := range r.Hashes {
			key := r.Algorithm + ":" + hash
			if seen[key] {
				t.Errorf("duplicate fingerprint %s", key)
			}
			seen[key] = true
		}
	}
	// These are startup-only one-line imports from the primary research, not full
	// payloads. Do not silently promote them to a confirmed-payload fingerprint.
	for _, h := range []string{"sha256:21f28e8517a10ffe431f8d68f5875c85eca4001ae6d118322b0a41873998eb5e", "sha256:325e7e9f0ec94e41ad1a1b7a3f18a6b8b5bffece2e2b97b8d3369eb967452f93"} {
		if seen[h] {
			t.Error("weak startup-only fingerprint included", h)
		}
	}
}
