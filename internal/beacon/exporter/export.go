// Package exporter writes immutable disk artifacts with internally compressed blocks and publishes the signed root last.
package exporter

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/beacon/catalog"
	"shixpeer.com/ward/internal/compactdb"
	"shixpeer.com/ward/internal/filelock"
	"shixpeer.com/ward/internal/snapshot"
	"shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/projectscan"
	"slices"
	"strings"
	"time"
)

func Export(ctx context.Context, dir string, s catalog.Summary, key ed25519.PrivateKey, base string, ttl time.Duration, now time.Time, policies ...*diagnostics.Policy) (snapshot.Manifest, error) {
	return export(ctx, dir, s, key, base, ttl, now, nil, policies...)
}

// ExportWithNews publishes reviewed news through the same signature/expiry chain as rules.
// A nil feed preserves legacy advisory publication. An explicit feed replaces it.
func ExportWithNews(ctx context.Context, dir string, s catalog.Summary, key ed25519.PrivateKey, base string, ttl time.Duration, now time.Time, news *snapshot.ThreatCatalog, policy *diagnostics.Policy, projects ...*projectscan.Policy) (snapshot.Manifest, error) {
	var inspection *projectscan.Policy
	if len(projects) > 0 {
		inspection = projects[0]
	}
	return exportWithProjects(ctx, dir, s, key, base, ttl, now, news, inspection, policy)
}
func export(ctx context.Context, dir string, s catalog.Summary, key ed25519.PrivateKey, base string, ttl time.Duration, now time.Time, editorial *snapshot.ThreatCatalog, policies ...*diagnostics.Policy) (snapshot.Manifest, error) {
	return exportWithProjects(ctx, dir, s, key, base, ttl, now, editorial, nil, policies...)
}
func exportWithProjects(ctx context.Context, dir string, s catalog.Summary, key ed25519.PrivateKey, base string, ttl time.Duration, now time.Time, editorial *snapshot.ThreatCatalog, inspection *projectscan.Policy, policies ...*diagnostics.Policy) (snapshot.Manifest, error) {
	var m snapshot.Manifest
	if len(key) != ed25519.PrivateKeySize {
		return m, errors.New("invalid signing key")
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		return m, errors.New("TTL must be positive and at most 7 days")
	}
	if e := os.MkdirAll(dir, 0755); e != nil {
		return m, e
	}
	unlock, e := filelock.Acquire(ctx, filepath.Join(dir, ".export.lock"), false)
	if e != nil {
		return m, e
	}
	defer unlock()
	m = snapshot.Manifest{Version: snapshot.Version, Format: compactdb.Format, Revision: now.UnixNano(), CreatedAt: now.UTC(), ExpiresAt: now.Add(ttl).UTC(), BaseURL: base, Profile: s.Profile, Generation: s.Generation, Sources: s.Sources, ProductPolicy: s.ProductPolicy}
	if e := inspection.Validate(); e != nil {
		return m, e
	}
	m.ProjectInspection = inspection
	if len(policies) > 0 {
		m.Diagnostics = policies[0]
		if e := m.Diagnostics.Validate(); e != nil {
			return m, e
		}
		if m.Diagnostics != nil && m.Diagnostics.Version >= 2 {
			m.DiagnosticsV2 = &diagnostics.Policy{Version: 2}
			m.DiagnosticsV3 = &diagnostics.Policy{Version: 3}
			legacy := &diagnostics.Policy{Version: 1}
			for _, recipe := range m.Diagnostics.Recipes {
				if recipe.Checks[0].Purpose == "" {
					legacy.Recipes = append(legacy.Recipes, recipe)
				} else if slices.ContainsFunc(recipe.Checks, func(c diagnostics.Check) bool { return c.MinimumVersion() == 3 }) {
					m.DiagnosticsV3.Recipes = append(m.DiagnosticsV3.Recipes, recipe)
				} else {
					m.DiagnosticsV2.Recipes = append(m.DiagnosticsV2.Recipes, recipe)
				}
			}
			m.Diagnostics = legacy
			if len(m.DiagnosticsV3.Recipes) == 0 {
				m.DiagnosticsV3 = nil
			}
		}
	}
	if editorial != nil {
		if e := editorial.Validate(); e != nil {
			return m, e
		}
		m.Threats = editorial
	} else {
		news, err := catalog.NewsFromSummary(ctx, s)
		if err != nil {
			return m, err
		}
		m.Threats = &snapshot.ThreatCatalog{Version: 1, Scope: "critical-and-known-exploited", Items: []snapshot.ThreatItem{}}
		for _, row := range news {
			// Retain original source/ID even when a CVE alias links multiple sources.
			if len(row.Source) > 128 || len(row.ID) > 256 || strings.ContainsAny(row.Source+row.ID, "\x00\r\n\t") {
				continue
			}
			item := snapshot.ThreatItem{Source: row.Source, ID: row.ID, Severity: row.Severity, KnownExploited: row.KnownExploited}
			if len(row.Summary) <= 1024 {
				item.Summary = row.Summary
			}
			if _, err := time.Parse(time.RFC3339, row.Modified); err == nil {
				item.Modified = row.Modified
			}
			for _, alias := range row.Aliases {
				if len(item.Aliases) < 16 && alias != "" && len(alias) <= 256 && !strings.ContainsAny(alias, "\x00\r\n\t") {
					item.Aliases = append(item.Aliases, alias)
				}
			}
			for _, ref := range row.References {
				u, err := url.Parse(ref)
				if len(item.References) < 3 && len(ref) <= 1024 && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
					item.References = append(item.References, ref)
				}
			}
			m.Threats.Items = append(m.Threats.Items, item)
			encoded, err := json.Marshal(m.Threats)
			if err != nil {
				return m, err
			}
			if len(encoded) > 128<<10 {
				m.Threats.Items = m.Threats.Items[:len(m.Threats.Items)-1]
				break
			}
		}
	}
	var old snapshot.Manifest
	if b, e := os.ReadFile(filepath.Join(dir, "manifest.json")); e == nil {
		old, _ = snapshot.Verify(b, key.Public().(ed25519.PublicKey), now)
		if m.Revision <= old.Revision {
			m.Revision = old.Revision + 1
		}
	}
	for _, b := range s.Buckets {
		if e = ctx.Err(); e != nil {
			return m, e
		}
		// Fingerprint the disk file with a fixed buffer. Reuse its immutable wire object.
		h := sha256.New()
		f, e := os.Open(b.Path)
		if e != nil {
			return m, e
		}
		n, e := io.Copy(h, f)
		f.Close()
		if e != nil {
			return m, e
		}
		sum := hex.EncodeToString(h.Sum(nil))
		var obj snapshot.Object
		for _, o := range old.Objects {
			if o.Slot == b.Slot && o.SHA256 == sum {
				if st, e := os.Stat(filepath.Join(dir, o.Name())); e == nil && st.Size() == o.Bytes {
					obj = o
					break
				}
			}
		}
		if obj.SHA256 == "" {
			obj, e = copyObject(ctx, dir, b, sum, n)
			if e != nil {
				return m, e
			}
		}
		m.Objects = append(m.Objects, obj)
	}
	raw, e := snapshot.Sign(m, key)
	if e != nil {
		return m, e
	}
	if _, e = snapshot.Verify(raw, key.Public().(ed25519.PublicKey), now); e != nil {
		return m, e
	}
	return m, atomicfile.Write(filepath.Join(dir, "manifest.json"), raw, 0644)
}
func copyObject(ctx context.Context, dir string, b compactdb.Bucket, sum string, n int64) (snapshot.Object, error) {
	obj := snapshot.Object{Slot: b.Slot, SHA256: sum, Bytes: n, Rows: b.Rows}
	if n > snapshot.MaxObject {
		return obj, fmt.Errorf("bucket %s exceeds object bound", b.Slot)
	}
	f, e := os.Open(b.Path)
	if e != nil {
		return obj, e
	}
	defer f.Close()
	temp, e := os.CreateTemp(dir, ".object-*")
	if e != nil {
		return obj, e
	}
	defer temp.Close()
	defer os.Remove(temp.Name())
	h := sha256.New()
	copied, e := io.CopyBuffer(io.MultiWriter(temp, h), &contextReader{ctx, f}, make([]byte, 32<<10))
	if e != nil {
		return obj, e
	}
	if copied != n || hex.EncodeToString(h.Sum(nil)) != sum {
		return obj, errors.New("catalog changed during export")
	}
	if e = temp.Chmod(0644); e != nil {
		return obj, e
	}
	if e = temp.Sync(); e != nil {
		return obj, e
	}
	if e = temp.Close(); e != nil {
		return obj, e
	}
	return obj, os.Rename(temp.Name(), filepath.Join(dir, obj.Name()))
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(b)
}
