package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shixpeer.com/ward/internal/atomicfile"
)

// CERTFRProvider imports official bulletins as CVE-linked evidence. Free-form
// affected-system descriptions are never interpreted as executable version rules.
type CERTFRProvider struct{ documentSource }

var certFRReference = regexp.MustCompile(`^(CERTFR|CERTA)-[12][0-9]{3}-(AVI|ALE)-[0-9]{2,4}$`)

type certFRIndexEntry struct {
	Reference string `json:"reference"`
	URL       string `json:"json_url"`
	Revision  string `json:"last_revision_date"`
}
type certFRCheckpoint struct{ Revision, Digest string }

func (p *CERTFRProvider) Sync(ctx context.Context, _ string) (Batch, error) {
	dir, err := os.MkdirTemp("", "ward-certfr-")
	if err != nil {
		return Batch{}, err
	}
	defer os.RemoveAll(dir)
	inputs, err := p.prepare(ctx, dir)
	if err != nil {
		return Batch{}, err
	}
	batch := Batch{Full: true, FetchedAt: time.Now().UTC()}
	for _, in := range inputs {
		if err = Walk(ctx, in, func(a Advisory) error { batch.Advisories = append(batch.Advisories, a); return nil }); err != nil {
			return Batch{}, err
		}
	}
	return batch, nil
}

func (p *CERTFRProvider) prepare(ctx context.Context, cache string) ([]Input, error) {
	d := p.definition
	base, err := url.Parse(d.URL)
	if err != nil || base == nil || (base.Path != "/avis/json/" && base.Path != "/alerte/json/") || base.RawQuery != "" || base.Fragment != "" || d.Path != "" {
		return nil, errors.New("CERT-FR requires an /avis/json/ or /alerte/json/ collection URL")
	}
	// Keep resumable backfill files outside the catalog's flat raw-cache
	// pruning. Other sources may publish while this collection is incomplete.
	collectionHash := sha256.Sum256([]byte(d.URL))
	cache = filepath.Join(cache, "certfr-"+hex.EncodeToString(collectionHash[:8]))
	if err = os.MkdirAll(cache, 0700); err != nil {
		return nil, err
	}
	index, err := cachedInput(ctx, d, d.URL, cache)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(index.Path)
	if err != nil {
		return nil, err
	}
	var entries []certFRIndexEntry
	if err = json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("CERT-FR index: %w", err)
	}
	if len(entries) == 0 || len(entries) > 50000 {
		return nil, errors.New("CERT-FR index count outside 1..50000")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Reference < entries[j].Reference })
	out := make([]Input, 0, len(entries))
	seen := map[string]bool{}
	var total int64
	keep := map[string]bool{}
	indexHash := sha256.Sum256([]byte(d.URL))
	keep[hex.EncodeToString(indexHash[:])+".body"] = true
	keep[hex.EncodeToString(indexHash[:])+".json"] = true
	for _, entry := range entries {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		prefix := strings.TrimSuffix(base.Path, "json/")
		kind := "-AVI-"
		if prefix == "/alerte/" {
			kind = "-ALE-"
		}
		if !certFRReference.MatchString(entry.Reference) || !strings.Contains(entry.Reference, kind) || seen[entry.Reference] {
			return nil, errors.New("invalid or duplicate CERT-FR reference")
		}
		seen[entry.Reference] = true
		expected := prefix + entry.Reference + "/json/"
		target := *base
		target.Path = expected
		// Discovery never expands the host/path allowlist or follows arbitrary links.
		resolved := base.ResolveReference(&url.URL{Path: expected}).String()
		supplied, e := base.Parse(entry.URL)
		if e != nil || supplied.String() != resolved {
			return nil, errors.New("CERT-FR index contains an unexpected document URL")
		}
		sum := sha256.Sum256([]byte(target.String()))
		id := hex.EncodeToString(sum[:])
		checkpoint := filepath.Join(cache, id+".certfr.json")
		keep[id+".body"] = true
		keep[id+".json"] = true
		keep[id+".certfr.json"] = true
		var old certFRCheckpoint
		checkpointRaw, _ := os.ReadFile(checkpoint)
		_ = json.Unmarshal(checkpointRaw, &old)
		in := Input{}
		// Reuse only bytes whose SHA-256 agrees with the completed revision. An
		// interrupted backfill resumes without treating a partial collection as full.
		if entry.Revision != "" && old.Revision == entry.Revision && len(old.Digest) == 64 {
			path := filepath.Join(cache, id+".body")
			f, e := os.Open(path)
			if e == nil {
				h := sha256.New()
				n, readErr := io.Copy(h, io.LimitReader(f, 2<<20+1))
				f.Close()
				if readErr == nil && n <= 2<<20 && hex.EncodeToString(h.Sum(nil)) == old.Digest {
					in = Input{Path: path, Digest: old.Digest}
					if budget, _ := ctx.Value(downloadKey{}).(*downloadBudget); budget != nil {
						in, err = budget.pin(path, id, old.Digest)
						if err != nil {
							return nil, err
						}
					}
				}
			}
		}
		if in.Path == "" {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			detailDef := d
			detailDef.MaxBytes = 2 << 20
			in, err = cachedInput(ctx, detailDef, target.String(), cache)
			if err != nil {
				return nil, fmt.Errorf("CERT-FR %s (backfill cached; retry later): %w", entry.Reference, err)
			}
		}
		st, statErr := os.Stat(in.Path)
		if statErr != nil {
			return nil, statErr
		}
		total += st.Size()
		if total > 2<<30 {
			return nil, errors.New("CERT-FR collection exceeds 2 GiB")
		}
		in.Kind = "certfr-document"
		in.Link = target.String()
		// Validate before checkpointing so a malformed document is never accepted.
		if err = Walk(ctx, in, func(Advisory) error { return nil }); err != nil {
			return nil, err
		}
		if err = atomicfile.JSON(checkpoint, certFRCheckpoint{entry.Revision, in.Digest}); err != nil {
			return nil, err
		}
		in.Dependencies = append(in.Dependencies, checkpoint)
		out = append(out, in)
	}
	out[0].Dependencies = append(out[0].Dependencies, index.Path)
	out[0].Dependencies = append(out[0].Dependencies, index.Dependencies...)
	// Only a complete collection permits pruning documents removed upstream.
	cached, err := os.ReadDir(cache)
	if err != nil {
		return nil, err
	}
	for _, ent := range cached {
		if !ent.IsDir() && !keep[ent.Name()] {
			if err = os.Remove(filepath.Join(cache, ent.Name())); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func streamCERTFR(r io.Reader, link string, emit func(Advisory) error) error {
	raw, err := io.ReadAll(io.LimitReader(r, 2<<20+1))
	if err != nil {
		return err
	}
	if len(raw) > 2<<20 {
		return errors.New("CERT-FR document exceeds 2 MiB")
	}
	var doc struct {
		Reference string `json:"reference"`
		Title     string `json:"title"`
		Summary   string `json:"summary"`
		CVEs      []struct {
			Name string `json:"name"`
		} `json:"cves"`
		Affected  []json.RawMessage `json:"affected_systems"`
		Revisions []struct {
			Date string `json:"revision_date"`
		} `json:"revisions"`
		Links []struct {
			URL string `json:"url"`
		} `json:"links"`
		Vendor []struct {
			URL string `json:"url"`
		} `json:"vendor_advisories"`
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if !certFRReference.MatchString(doc.Reference) || strings.TrimSpace(doc.Title) == "" {
		return errors.New("invalid CERT-FR bulletin")
	}
	u, err := url.Parse(link)
	if err != nil || !strings.HasSuffix(u.Path, "/"+doc.Reference+"/json/") {
		return errors.New("CERT-FR document/reference mismatch")
	}
	u.Path = strings.TrimSuffix(u.Path, "json/")
	refs := []string{u.String()}
	for _, group := range [][]struct {
		URL string `json:"url"`
	}{doc.Links, doc.Vendor} {
		for _, ref := range group {
			if safeReference(ref.URL) {
				refs = append(refs, ref.URL)
			}
		}
	}
	a := Advisory{ID: doc.Reference, Summary: strings.TrimSpace(doc.Title + "\n" + doc.Summary), Raw: raw, References: refs, UnmappedAffected: len(doc.Affected)}
	// The API dates have no timezone; retain their date precision rather than
	// inventing publication instants. Raw revision strings remain in source data.
	for _, rev := range doc.Revisions {
		if len(rev.Date) < 10 {
			return errors.New("invalid CERT-FR revision date")
		}
		at, e := time.Parse("2006-01-02", rev.Date[:10])
		if e != nil {
			return e
		}
		if a.Published.IsZero() || at.Before(a.Published) {
			a.Published = at
		}
		if at.After(a.Modified) {
			a.Modified = at
		}
	}
	seen := map[string]bool{}
	if len(doc.CVEs) > 4096 {
		return errors.New("CERT-FR CVE count exceeds bound")
	}
	for _, cve := range doc.CVEs {
		if !cveID.MatchString(cve.Name) {
			return errors.New("invalid CERT-FR CVE")
		}
		if seen[cve.Name] {
			continue
		}
		seen[cve.Name] = true
		row := a
		row.ID = doc.Reference + ":" + cve.Name
		row.Aliases = []string{cve.Name}
		if err = emit(row); err != nil {
			return err
		}
	}
	if len(seen) == 0 {
		return emit(a)
	}
	// Neither an alert, its closed_at, nor risk prose establishes exploitation,
	// a CVE withdrawal, or a confirmed local compromise.
	return nil
}
