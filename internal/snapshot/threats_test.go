package snapshot

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestThreatCatalogValidation(t *testing.T) {
	good := ThreatItem{Source: "vendor", ID: "CVE-2026-1234", Summary: "Fixture", Aliases: []string{"VENDOR-1"}, Modified: "2026-12-01T10:00:00Z", References: []string{"https://example.test/advisory"}}
	valid := func() *ThreatCatalog {
		return &ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []ThreatItem{good}}
	}
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	var absent *ThreatCatalog
	if err := absent.Validate(); err != nil {
		t.Fatal("legacy manifest rejected", err)
	}
	for _, mutate := range []func(*ThreatCatalog){
		func(c *ThreatCatalog) { c.Version = 2 }, func(c *ThreatCatalog) { c.Scope = "arbitrary" },
		func(c *ThreatCatalog) { c.Items = append(c.Items, c.Items[0]) },
		func(c *ThreatCatalog) { c.Items[0].Source = "" }, func(c *ThreatCatalog) { c.Items[0].ID = "line\nbreak" },
		func(c *ThreatCatalog) { c.Items[0].Summary = strings.Repeat("x", 1025) },
		func(c *ThreatCatalog) { c.Items[0].Modified = "yesterday" },
		func(c *ThreatCatalog) { c.Items[0].References = []string{"http://example.test"} },
		func(c *ThreatCatalog) { c.Items[0].References = []string{"https://secret@example.test"} },
		func(c *ThreatCatalog) { c.Items[0].Aliases = make([]string, 17) },
	} {
		c := valid()
		mutate(c)
		if c.Validate() == nil {
			t.Fatalf("accepted invalid catalog: %+v", c)
		}
	}
	tooMany := valid()
	for n := 0; n < 201; n++ {
		item := good
		item.ID = fmt.Sprintf("ITEM-%d", n)
		tooMany.Items = append(tooMany.Items, item)
	}
	if tooMany.Validate() == nil {
		t.Fatal("unbounded catalog accepted")
	}
	oversized := valid()
	oversized.Items = nil
	for n := 0; n < 200; n++ {
		item := good
		item.ID = fmt.Sprintf("ITEM-%d", n)
		item.Summary = strings.Repeat("x", 1024)
		item.References = []string{"https://example.test/" + strings.Repeat("a", 950), "https://example.test/" + strings.Repeat("b", 950)}
		oversized.Items = append(oversized.Items, item)
	}
	if oversized.Validate() == nil {
		t.Fatal("oversized catalog accepted")
	}
	// Catalog schema cannot transport recipe commands through its source-facts contract.
	raw, _ := json.Marshal(valid())
	if strings.Contains(string(raw), "command") {
		t.Fatal("unexpected command field")
	}
}
