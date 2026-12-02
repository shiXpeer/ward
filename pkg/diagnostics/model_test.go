package diagnostics

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyRejectsCommandsAndUnboundedPaths(t *testing.T) {
	valid := func() *Policy {
		return &Policy{Version: 1, Recipes: []Recipe{{ID: "fixture", Revision: 1, Source: "vendor", AdvisoryIDs: []string{"CVE-2026-1234"}, Platforms: []string{"linux"}, Summary: "Fixture-only configuration condition", Checks: []Check{{ID: "setting", Kind: "json_boolean", Path: "/etc/fixture.json", Keys: []string{"feature"}, Equals: "true"}}}}}
	}
	if e := valid().Validate(); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Check){func(c *Check) { c.Kind = "shell" }, func(c *Check) { c.Path = "/etc/../private/config.json" }, func(c *Check) { c.Path = "/tmp/config.json" }, func(c *Check) { c.Equals = "$(touch /tmp/no)" }, func(c *Check) { c.Keys = nil }, func(c *Check) { c.Port = 80 }} {
		p := valid()
		change(&p.Recipes[0].Checks[0])
		if p.Validate() == nil {
			t.Fatal("accepted unsafe recipe")
		}
	}
	file := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(file, []byte(`{"version":1,"recipes":[],"command":"anything"}`), 0600)
	if _, e := LoadPolicy(file); e == nil {
		t.Fatal("unknown executable input accepted")
	}
}
