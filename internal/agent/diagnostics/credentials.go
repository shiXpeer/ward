package diagnostics

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
)

// Only inert bounded YAML/JSON values. Aliases, anchors, merge keys, duplicate
// keys, custom tags and multiple documents fail closed; no template evaluation.
func credentialDocument(raw []byte) (map[string]any, error) {
	var doc yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(raw))
	if e := d.Decode(&doc); e != nil {
		return nil, e
	}
	var extra yaml.Node
	if e := d.Decode(&extra); e != io.EOF {
		return nil, errors.New("multiple YAML documents")
	}
	budget := 8192
	var read func(*yaml.Node, int) (any, error)
	read = func(n *yaml.Node, depth int) (any, error) {
		budget--
		if budget < 0 || depth > 16 || n.Anchor != "" || n.Kind == yaml.AliasNode {
			return nil, errors.New("unsupported YAML graph")
		}
		switch n.Kind {
		case yaml.DocumentNode:
			if len(n.Content) != 1 {
				return nil, errors.New("empty YAML")
			}
			return read(n.Content[0], depth+1)
		case yaml.MappingNode:
			out := map[string]any{}
			for i := 0; i < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Value == "<<" {
					return nil, errors.New("unsupported YAML key")
				}
				if _, ok := out[k.Value]; ok {
					return nil, errors.New("duplicate YAML key")
				}
				v, e := read(n.Content[i+1], depth+1)
				if e != nil {
					return nil, e
				}
				out[k.Value] = v
			}
			return out, nil
		case yaml.SequenceNode:
			a := []any{}
			for _, v := range n.Content {
				x, e := read(v, depth+1)
				if e != nil {
					return nil, e
				}
				a = append(a, x)
			}
			return a, nil
		case yaml.ScalarNode:
			if n.Tag != "!!str" && n.Tag != "!!bool" && n.Tag != "!!int" && n.Tag != "!!null" {
				return nil, errors.New("unsupported YAML scalar")
			}
			return n.Value, nil
		}
		return nil, errors.New("unsupported YAML node")
	}
	v, e := read(&doc, 0)
	m, ok := v.(map[string]any)
	if e != nil || !ok {
		return nil, errors.New("unsupported credential document")
	}
	return m, nil
}
func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func list(v any) []any            { a, _ := v.([]any); return a }
func domainText(v any) (string, bool) {
	s, ok := v.(string)
	s = strings.ToLower(strings.TrimSpace(s))
	if !ok || len(s) == 0 || len(s) > 253 || strings.ContainsAny(s, "/:@${} \\?#\r\n\x00") {
		return "", false
	}
	if strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-.*") != "" {
		return "", false
	}
	return s, true
}
func domainAllowed(domain, pattern string) bool {
	if domain == pattern {
		return true
	}
	return strings.HasPrefix(pattern, "*.") && !strings.Contains(domain, "*") && strings.HasSuffix(domain, pattern[1:]) && len(domain) > len(pattern)-1
}
func observeCredentials(ctx context.Context, s inventory.Snapshot, c model.Check, roots ObservationRoots, files []locatedFile, bad bool) model.Evidence {
	out := model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "Credential approval/kit metadata could not be established. Secrets and environment values are never read."}
	approvals := map[string]map[string][]string{}
	kits := []map[string]any{}
	approvedFile := false
	for _, f := range files {
		if ctx.Err() != nil {
			return out
		}
		raw, status := readObservation(f.root, f.path)
		if status != "read" {
			bad = true
			continue
		}
		doc, e := credentialDocument(raw)
		if e != nil {
			bad = true
			continue
		}
		if b, ok := doc["bindings"]; ok {
			approvedFile = true
			bindings, ok := b.(map[string]any)
			if !ok {
				bad = true
				continue
			}
			for service, v := range bindings {
				if approvals[service] == nil {
					approvals[service] = map[string][]string{}
				}
				for _, mechanism := range []string{"apiKey", "oauth"} {
					for _, domain := range list(object(object(v)[mechanism])["domains"]) {
						x, ok := domainText(domain)
						if !ok {
							bad = true
							continue
						}
						approvals[service][mechanism] = append(approvals[service][mechanism], x)
					}
				}
			}
		} else {
			kits = append(kits, doc)
		}
	}
	count := 0
	for _, mechanisms := range approvals {
		for _, domains := range mechanisms {
			count += len(domains)
		}
	}
	if c.Kind == "credential_approvals" {
		out.Status = "absent"
		if bad {
			out.Status = "unknown"
		}
		if count > 0 {
			out.Status = "present"
		}
		out.Detail = "Inspected recorded credential-domain approvals only; this does not prove a secret exists or that a kit ran."
		return out
	}
	if len(kits) == 0 || !approvedFile {
		return out
	}
	requested, violations := 0, 0
	var inspect func(map[string]any)
	inspect = func(v map[string]any) {
		service, _ := v["service"].(string)
		if service != "" {
			for _, mechanism := range []string{"apiKey", "oauth"} {
				config := object(v[mechanism])
				if len(config) == 0 {
					continue
				}
				targets := list(config["inject"])
				if len(targets) == 0 {
					bad = true
					continue
				}
				for _, target := range targets {
					domain, ok := domainText(object(target)["domain"])
					if !ok {
						bad = true
						continue
					}
					requested++
					allowed := false
					for _, pattern := range approvals[service][mechanism] {
						allowed = allowed || domainAllowed(domain, pattern)
					}
					if len(approvals[service][mechanism]) > 0 && !allowed {
						violations++
					} else if !allowed {
						bad = true
					}
				}
			}
		}
		for _, value := range v {
			switch x := value.(type) {
			case map[string]any:
				inspect(x)
			case []any:
				for _, item := range x {
					if o := object(item); o != nil {
						inspect(o)
					}
				}
			}
		}
	}
	for _, kit := range kits {
		schema, _ := kit["schemaVersion"].(string)
		if schema != "2" && schema != "3" {
			bad = true
			continue
		}
		inspect(kit)
	}
	out.Status = "absent"
	if bad || requested == 0 {
		out.Status = "unknown"
	}
	if violations > 0 {
		out.Status = "present"
	}
	out.Detail = "Compared this kit's credential injection destinations against per-service, per-mechanism recorded approvals. No kit code, secrets or endpoints were executed/contacted. Execution history and key exposure are not established."
	return out
}
