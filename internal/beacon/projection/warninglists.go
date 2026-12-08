package projection

import (
	"encoding/json"
	"shixpeer.com/ward/internal/beacon/source"
	"shixpeer.com/ward/internal/compactdb"
	model "shixpeer.com/ward/pkg/warninglists"
	"strings"
)

func projectWarningList(sourceID string, a source.Advisory, put compactdb.Put) error {
	emit := func(key string, v any) error {
		b, e := json.Marshal(v)
		if e != nil {
			return e
		}
		return put("s", model.Prefix+key, b)
	}
	if a.WarningNotice != "" {
		return emit("license:"+a.ID, map[string]string{"source": sourceID, "text": a.WarningNotice})
	}
	list := a.WarningList
	if e := list.Validate(); e != nil {
		return e
	}
	m := model.Metadata{ID: sourceID + "/" + a.ID, Name: list.Name, Description: list.Description, Version: list.Version, Type: list.Type, Category: list.Category, Attributes: list.Attributes, SourceURL: "https://github.com/MISP/misp-warninglists/blob/main/lists/" + a.ID + "/list.json", License: "CC0-1.0 repository default; upstream exceptions and notices apply", Supported: model.Supported(list.Type), Entries: len(list.Entries)}
	if len(a.References) > 0 {
		m.SourceURL = a.References[0]
	}
	if len([]rune(m.Description)) > 256 {
		m.Description = string([]rune(m.Description)[:256])
	}
	if m.Supported {
		seen := map[string]bool{}
		for _, v := range list.Entries {
			key, normal, e := model.EntryKey(list.Type, v)
			if e != nil {
				m.InvalidEntries++
				continue
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			b, e := json.Marshal(model.Entry{ID: m.ID, Value: normal})
			if e != nil {
				return e
			}
			if e = put("s", key, b); e != nil {
				return e
			}
		}
	}
	if e := emit("meta:"+m.ID, m); e != nil {
		return e
	}
	// This is a contextual index, not an advisory, package rule or risk flag.
	return emit("catalog", map[string]any{"version": 1, "source": sourceID, "upstream": "https://github.com/MISP/misp-warninglists", "license_notices": strings.Join([]string{"https://github.com/MISP/misp-warninglists#license", "https://github.com/MISP/misp-warninglists/tree/main/doc/licenses"}, " ")})
}
