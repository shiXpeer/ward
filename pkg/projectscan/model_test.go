package projectscan

import (
	"encoding/json"
	"os"
	"testing"
)

func TestReviewedPolicyAndPathBoundaries(t *testing.T) {
	raw, e := os.ReadFile("../../configs/project-inspection.json")
	if e != nil {
		t.Fatal(e)
	}
	var p Policy
	if e = json.Unmarshal(raw, &p); e != nil {
		t.Fatal(e)
	}
	if e = p.Validate(); e != nil {
		t.Fatal(e)
	}
	glob, e := Glob("**/SKILL.md")
	if e != nil || !glob.MatchString("SKILL.md") || !glob.MatchString("skills/example/SKILL.md") || glob.MatchString("SKILL.md.js") {
		t.Fatal("wrong glob boundaries")
	}
	unicodeGlob, e := Glob("**/навык.md")
	if e != nil || !unicodeGlob.MatchString("проекты/навык.md") {
		t.Fatal("non-English path not matched")
	}
	any, e := Glob("**")
	if e != nil || !any.MatchString("odd\nname.js") {
		t.Fatal("newline hid file from fingerprint glob")
	}
	for _, path := range []string{"../secret", "a/../../b", "/etc/passwd", "a\\b", "a//b"} {
		if _, e = Glob(path); e == nil {
			t.Fatalf("accepted %q", path)
		}
	}
	p.Rules[0].Patterns = []string{"(?=unsupported)"}
	if p.Validate() == nil {
		t.Fatal("accepted unsupported executable-like regex")
	}
}
