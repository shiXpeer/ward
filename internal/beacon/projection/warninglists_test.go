package projection

import (
	"context"
	"encoding/json"
	matcher "shixpeer.com/ward/internal/agent/warninglists"
	"shixpeer.com/ward/internal/beacon/source"
	"shixpeer.com/ward/internal/compactdb"
	model "shixpeer.com/ward/pkg/warninglists"
	"strings"
	"testing"
)

func TestWarningListsStayContextualAndScoped(t *testing.T) {
	index := map[string][][]byte{}
	put := func(group, key string, b []byte) error {
		if group != "s" {
			t.Fatal("warning list became vulnerability/risk rule", group)
		}
		index[key] = append(index[key], b)
		return nil
	}
	lists := []model.List{
		{Name: "Shared cloud", Description: "Synthetic cloud context", Version: 1, Type: "hostname", Category: "known", Attributes: []string{"domain"}, Entries: []string{"example.com"}},
		{Name: "Public DNS", Version: 2, Type: "cidr", Attributes: []string{"ip-dst"}, Entries: []string{"192.0.2.0/24", "bad cidr"}},
		{Name: "Benign hashes", Version: 3, Type: "string", Attributes: []string{"sha256"}, Entries: []string{strings.Repeat("ab", 32)}},
		{Name: "Unsupported regex", Version: 1, Type: "regex", Entries: []string{".*"}},
	}
	for i := range lists {
		if e := Project(compactdb.All, "misp-warninglists", source.Advisory{ID: lists[i].Name, WarningList: &lists[i]}, put); e != nil {
			t.Fatal(e)
		}
	}
	lookup := func(ctx context.Context, g, k string, n int, emit func([]byte) error) error {
		for _, b := range index[k] {
			if e := emit(b); e != nil {
				return e
			}
		}
		return ctx.Err()
	}
	for _, tc := range []struct {
		kind, value string
		count       int
	}{{"domain", "child.example.com", 1}, {"domain", "notexample.com", 0}, {"ip-dst", "192.0.2.2", 1}, {"ip-src", "192.0.2.2", 0}, {"sha256", strings.Repeat("AB", 32), 1}, {"domain", "unlisted.invalid", 0}} {
		result, e := matcher.Check(context.Background(), lookup, tc.kind, tc.value)
		if e != nil || len(result.Matches) != tc.count || result.Coverage != "available" {
			t.Fatal(result, e)
		}
		if e = result.Validate(); e != nil {
			t.Fatal(e)
		}
		if tc.count > 0 && result.Assessment != "review_indicator_context" {
			t.Fatal("implicit safety verdict", result)
		}
	}
	var m model.Metadata
	json.Unmarshal(index[model.Prefix+"meta:misp-warninglists/Public DNS"][0], &m)
	if m.InvalidEntries != 1 {
		t.Fatal("lost coverage gap", m)
	}
	empty := func(context.Context, string, string, int, func([]byte) error) error { return nil }
	r, e := matcher.Check(context.Background(), empty, "domain", "example.com")
	if e != nil || r.Coverage != "unavailable" || r.Assessment != "unknown" {
		t.Fatal(r, e)
	}
}
