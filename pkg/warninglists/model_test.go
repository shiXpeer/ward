package warninglists

import (
	"slices"
	"strings"
	"testing"
)

func TestKeysRespectBoundariesAndTypes(t *testing.T) {
	for _, tc := range []struct{ attribute, value, want, absent string }{
		{"domain", "Sub.Example.COM.", Prefix + "host:example.com", Prefix + "host:ample.com"},
		{"url", "https://sub.example.com/private?q=x", Prefix + "host:example.com", Prefix + "exact:https://example.com"},
		{"ip-dst", "192.0.2.9", Prefix + "net:192.0.2.0/24", Prefix + "net:192.0.3.0/24"},
		{"ip-src", "192.0.2.0/24", Prefix + "net:192.0.0.0/16", Prefix + "net:192.0.2.9/32"},
		{"ip-dst", "::ffff:192.0.2.9", Prefix + "net:192.0.2.0/24", Prefix + "net:::ffff:192.0.2.0/120"},
		{"sha256", strings.Repeat("AB", 32), Prefix + "exact:" + strings.Repeat("ab", 32), Prefix + "host:" + strings.Repeat("ab", 32)},
	} {
		keys, e := CandidateKeys(tc.attribute, tc.value)
		if e != nil || !slices.Contains(keys, tc.want) || slices.Contains(keys, tc.absent) {
			t.Fatal(tc, keys, e)
		}
	}
	for _, tc := range [][2]string{{"url", "https://user:pass@example.com"}, {"ip-dst", "1.2.3.999"}, {"sha256", "abc"}, {"domain", "bad/example.com"}, {"unknown", "a"}} {
		if _, e := CandidateKeys(tc[0], tc[1]); e == nil {
			t.Fatal("accepted invalid IOC", tc)
		}
	}
	if got, e := Domain("bücher.example"); e != nil || got != "xn--bcher-kva.example" {
		t.Fatal(got, e)
	}
}
