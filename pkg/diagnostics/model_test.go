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

func TestV2RejectsUnsafeObservations(t *testing.T) {
	base := Check{ID: "file", Kind: "user_file_contains", Purpose: "indicator", Path: ".ssh/authorized_keys", Equals: "public-indicator"}
	for _, mutate := range []func(*Check){func(c *Check) { c.Path = "../escape" }, func(c *Check) { c.Path = "/etc/passwd" }, func(c *Check) { c.Kind = "shell" }, func(c *Check) { c.Purpose = "version" }, func(c *Check) { c.Equals = "" }, func(c *Check) { c.Keys = []string{"ignored"} }, func(c *Check) { c.Hashes = []string{"unexpected"} }} {
		c := base
		mutate(&c)
		if validateObservation(c) == nil {
			t.Fatal("unsafe observation accepted", c)
		}
	}
}

func TestMetadataObserversRequireTheirSignedCapability(t *testing.T) {
	c := Check{ID: "tool", Kind: "isolated_cli_version", Purpose: "version", Locations: []Location{{Root: "system", Path: "usr/local/bin/fixture"}}, Arguments: []string{"--version"}, Pattern: `^fixture ([0-9.]+)`, Ranges: []VersionRange{{Introduced: "0", Fixed: "2"}}}
	p := Policy{Version: 3, Recipes: []Recipe{{ID: "fixture", Revision: 1, Source: "fixture", AdvisoryIDs: []string{"FIXTURE-1"}, Platforms: []string{"darwin"}, Summary: "Fixture", Checks: []Check{c}}}}
	if e := p.Validate(); e != nil {
		t.Fatal(e)
	}
	p.Version = 2
	if p.Validate() == nil {
		t.Fatal("v3 operation accepted in v2")
	}
	p.Version = 3
	for _, mutate := range []func(*Check){func(c *Check) { c.Arguments = []string{"-c", "touch bad"} }, func(c *Check) { c.Locations[0].Path = "../escape" }, func(c *Check) { c.Pattern = "(" }, func(c *Check) { c.Purpose = "indicator" }} {
		clone := c
		clone.Locations = append([]Location{}, c.Locations...)
		mutate(&clone)
		p.Recipes[0].Checks = []Check{clone}
		if p.Validate() == nil {
			t.Fatal("unsafe metadata observer accepted", clone)
		}
	}
}
