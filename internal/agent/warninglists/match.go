// Package warninglists reads only authenticated, locally indexed Beacon data.
package warninglists

import (
	"context"
	"encoding/json"
	"slices"

	model "shixpeer.com/ward/pkg/warninglists"
)

type Lookup func(context.Context, string, string, int, func([]byte) error) error

func Check(ctx context.Context, lookup Lookup, attribute, value string) (model.Result, error) {
	out := model.Result{Version: 1, Coverage: "unavailable", Assessment: "unknown", Matches: []model.Match{}, Explanation: "Warning-list coverage is unavailable. This is not a safety verdict."}
	keys, e := model.CandidateKeys(attribute, value)
	if e != nil {
		return out, e
	}
	available := false
	if e = lookup(ctx, "s", model.Prefix+"catalog", 10, func(b []byte) error {
		var x struct {
			Version int `json:"version"`
		}
		if e := json.Unmarshal(b, &x); e != nil {
			return e
		}
		available = available || x.Version == 1
		return nil
	}); e != nil {
		return out, e
	}
	if !available {
		return out, nil
	}
	seen := map[string]bool{}
	metadata := map[string]model.Metadata{}
	for _, key := range keys {
		if e = lookup(ctx, "s", key, 10000, func(b []byte) error {
			var entry model.Entry
			if e := json.Unmarshal(b, &entry); e != nil {
				return e
			}
			if entry.ID == "" || len(entry.ID) > 256 {
				return nil
			}
			m, ok := metadata[entry.ID]
			if !ok {
				if e := lookup(ctx, "s", model.Prefix+"meta:"+entry.ID, 10, func(raw []byte) error { return json.Unmarshal(raw, &m) }); e != nil {
					return e
				}
				metadata[entry.ID] = m
			}
			if m.ID != entry.ID || !m.Supported || len(m.Attributes) > 0 && !slices.Contains(m.Attributes, attribute) {
				return nil
			}
			// Recompute the exact index key; wrong/tampered rows never widen matching.
			expected, _, e := model.EntryKey(m.Type, entry.Value)
			if e != nil || expected != key {
				return nil
			}
			identity := entry.ID + "\x00" + entry.Value
			if seen[identity] {
				return nil
			}
			seen[identity] = true
			if len(out.Matches) >= 32 {
				out.Truncated = true
				return nil
			}
			out.Matches = append(out.Matches, model.Match{Metadata: m, Entry: entry.Value})
			return nil
		}); e != nil {
			return out, e
		}
	}
	out.Coverage = "available"
	out.Assessment = "no_context_match"
	out.Explanation = "No matching warning-list context. This does not establish that the indicator is malicious or safe."
	if len(out.Matches) > 0 {
		out.Assessment = "review_indicator_context"
		out.Explanation = "Known infrastructure or possible false-positive context. Keep the original IOC evidence and review it; shared services can also be abused."
	}
	return out, nil
}
