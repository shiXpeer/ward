// Package diagnostics executes only typed, bounded local observations.
// Recipes never contain executable code, networking destinations or remediation.
package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"shixpeer.com/ward/internal/agent/database"
	"shixpeer.com/ward/internal/agent/scan"
	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/filelock"
	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
)

// Run verifies current installed software using one already authenticated publication.
// collect is the existing unprivileged inventory collector, injectable in fixture tests.
func Run(ctx context.Context, db *database.Reader, source, id string, collect func(context.Context) (inventory.Snapshot, error)) (model.Result, error) {
	return RunWithProgress(ctx, db, source, id, collect, nil)
}
func RunWithProgress(ctx context.Context, db *database.Reader, source, id string, collect func(context.Context) (inventory.Snapshot, error), progress func(model.Progress)) (model.Result, error) {
	home, _ := os.UserHomeDir()
	return RunWithRoots(ctx, db, source, id, collect, progress, ObservationRoots{Home: home})
}
func RunWithRoots(ctx context.Context, db *database.Reader, source, id string, collect func(context.Context) (inventory.Snapshot, error), progress func(model.Progress), roots ObservationRoots) (model.Result, error) {
	emit := func(id, kind, status, detail string) {
		if progress != nil {
			progress(model.Progress{Type: "step", ID: id, Kind: kind, Status: status, Detail: detail})
		}
	}
	r := model.Result{Version: 1, Source: source, AdvisoryID: id, PublicationRevision: db.Manifest.Revision, StartedAt: time.Now().UTC(), Status: "inconclusive", Summary: "The check could not be completed.", Evidence: []model.Evidence{}, Compromise: "not_checked"}
	if !model.ValidIdentity(source, id) {
		return r, errors.New("invalid diagnostic identity")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	emit("inventory", "inventory", "running", "Reading installed software on this Mac.")
	snap, e := collect(ctx)
	if e != nil {
		r.FinishedAt = time.Now().UTC()
		return r, e
	}
	if e = snap.Validate(); e != nil {
		r.FinishedAt = time.Now().UTC()
		return r, e
	}
	emit("inventory", "inventory", "completed", "Installed software inventory refreshed.")
	for _, policy := range []*model.Policy{db.Manifest.DiagnosticsV3, db.Manifest.DiagnosticsV2} {
		if policy == nil {
			continue
		}
		var selected []model.Recipe
		for _, recipe := range policy.Recipes {
			if recipe.Source == source && slices.Contains(recipe.AdvisoryIDs, id) && slices.Contains(recipe.Platforms, snap.Host.OS) {
				selected = append(selected, recipe)
			}
		}
		if len(selected) == 1 && selected[0].Checks[0].Purpose != "" {
			roots.warningLookup = db.Lookup
			roots.policy = db.Manifest.ProductPolicy
			roots.advisoryIDs = []string{id}
			result := runObservations(ctx, r, snap, selected[0], roots, emit)
			return result, ctx.Err()
		}
	}
	emit("versions", "version_matching", "running", "Comparing installed versions with this issue.")
	report := scan.New(snap)
	ids := map[string]bool{id: true}
	// Only aliases explicitly published for this source/ID may widen the query.
	if db.Manifest.Threats != nil {
		for _, item := range db.Manifest.Threats.Items {
			if item.Source == source && item.ID == id {
				for _, alias := range item.Aliases {
					ids[alias] = true
				}
			}
		}
	}
	if e = scan.RunForAdvisories(ctx, &report, db, ids); e != nil {
		r.FinishedAt = time.Now().UTC()
		return r, e
	}
	for _, f := range report.Findings {
		exact := f.Source == source && f.ID == id
		cve := false
		for _, alias := range append([]string{f.ID}, f.Aliases...) {
			if model.ValidCVE(alias) && ids[alias] {
				cve = true
			}
		}
		if !exact && !cve {
			continue
		}
		if f.Status == "affected" {
			r.Matches++
		} else if f.Status == "review" {
			r.Review++
		}
		if f.Status == "affected" || f.Status == "review" {
			if len(r.Components) < 32 && len(f.Component) <= 256 && len(f.Version) <= 128 && len(f.Origin) <= 512 {
				r.Components = append(r.Components, model.MatchedComponent{Component: f.Component, Version: f.Version, Origin: f.Origin, Status: f.Status})
			} else {
				r.OmittedMatches++
			}
		}
	}
	for _, c := range report.Components {
		if slices.Contains([]string{"NOT_CHECKED", "INCOMPLETE"}, c.Result) {
			r.CoverageGaps++
		}
	}
	r.CoverageGaps += len(report.Coverage)
	r.Status = "not_observed"
	r.Summary = "No version matches were found in the software Ward could check."
	if r.Matches+r.Review > 0 {
		r.Status = "needs_review"
		r.Summary = "A possible issue remains. Its operating conditions still need checking."
	} else if r.CoverageGaps > 0 {
		r.Status = "inconclusive"
		r.Summary = "No matches found in checked software; some software could not be checked."
	}
	r.Evidence = append(r.Evidence, model.Evidence{CheckID: "versions", Kind: "version_matching", Status: r.Status, Detail: "Fresh local inventory and signed advisory rules; this does not establish runtime exploitability."})
	emit("versions", "version_matching", r.Status, r.Summary)
	policy := db.Manifest.Diagnostics
	if policy != nil && r.Matches+r.Review > 0 {
		// Multiple matching recipes are not combined into a fabricated definitive verdict.
		var selected []model.Recipe
		for _, recipe := range policy.Recipes {
			if recipe.Source == source && slices.Contains(recipe.AdvisoryIDs, id) && slices.Contains(recipe.Platforms, snap.Host.OS) {
				selected = append(selected, recipe)
			}
		}
		if len(selected) == 1 {
			recipe := selected[0]
			r.RecipeID = recipe.ID
			r.RecipeRevision = recipe.Revision
			absent, unknown := false, r.OmittedMatches > 0
			weak := false
			foreignScope := false
			for _, component := range r.Components {
				if strings.HasPrefix(component.Origin, "docker:") {
					foreignScope = true
				}
			}
			for _, check := range recipe.Checks {
				if e = ctx.Err(); e != nil {
					r.FinishedAt = time.Now().UTC()
					return r, e
				}
				emit(check.ID, check.Kind, "running", "Checking a required operating condition.")
				evidence := model.Evidence{CheckID: check.ID, Kind: check.Kind, Status: "unknown", Detail: "Host observations cannot establish conditions inside matched containers."}
				if !foreignScope {
					evidence = observe(ctx, snap, check, "/etc")
				}
				weak = weak || check.Kind == "listener"
				if check.Kind == "component_binary_bits" && !foreignScope {
					evidence = observeComponentBits(r.Components, r.OmittedMatches, check, binaryRoots)
				}
				emit(check.ID, check.Kind, evidence.Status, evidence.Detail)
				r.Evidence = append(r.Evidence, evidence)
				absent = absent || evidence.Status == "absent"
				unknown = unknown || evidence.Status != "present" && evidence.Status != "absent"
			}
			if unknown {
				r.Status = "inconclusive"
				r.Summary = "Some required checks could not be completed."
			} else if absent {
				r.Status = "condition_not_observed"
				r.Summary = "A required condition was not observed. This result applies only to the checks performed."
			} else if r.Matches > 0 && !weak {
				r.Status = "conditions_observed"
				r.Summary = "The affected version and checked conditions match. Review the recommended fix."
			}
		}
	}
	r.FinishedAt = time.Now().UTC()
	return r, nil
}
func observe(ctx context.Context, s inventory.Snapshot, c model.Check, root string) model.Evidence {
	out := model.Evidence{CheckID: c.ID, Kind: c.Kind, Status: "unknown", Detail: "The condition could not be established."}
	if ctx.Err() != nil {
		out.Status = "failed"
		return out
	}
	switch c.Kind {
	case "host_architecture":
		if s.Host.Architecture != "" {
			out.Status = "absent"
			if s.Host.Architecture == c.Equals {
				out.Status = "present"
			}
			out.Detail = "Host architecture compared; this does not establish the architecture of every process or container."
		}
	case "listener":
		// Absence is reliable only with no collector coverage gap for socket observations.
		for _, note := range s.Coverage {
			if strings.Contains(note.Source, "listen") || strings.Contains(note.Source, "socket") || note.Source == "ss" || note.Source == "lsof" {
				return out
			}
		}
		for _, l := range s.Listeners {
			if l.Port == c.Port && l.Protocol == c.Protocol {
				out.Status = "present"
				out.Detail = "A local listener was observed; ownership and Internet reachability are not established."
				return out
			}
		}
		// Current inventory has no explicit per-probe completeness certificate.
		out.Detail = "No matching listener observed; collector completeness is not independently established."
	case "json_boolean":
		value, status := readBoolean(root, strings.TrimPrefix(c.Path, "/etc/"), c.Keys)
		out.Status = status
		if status == "present" {
			out.Status = "absent"
			if value == (c.Equals == "true") {
				out.Status = "present"
			}
			out.Detail = "The named JSON boolean was compared. Configuration contents were not retained."
		}
	}
	return out
}
func readBoolean(root, path string, keys []string) (bool, string) {
	dir, e := os.OpenRoot(root)
	if e != nil {
		return false, "unavailable"
	}
	defer dir.Close()
	f, e := dir.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return false, "unavailable"
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return false, "unavailable"
	}
	raw, e := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if e != nil || len(raw) > 64<<10 {
		return false, "unavailable"
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	value, e := jsonValue(d, 0)
	if e != nil {
		return false, "unavailable"
	}
	if _, e = d.Token(); e != io.EOF {
		return false, "unavailable"
	}
	for _, key := range keys {
		object, ok := value.(map[string]any)
		if !ok {
			return false, "unknown"
		}
		value, ok = object[key]
		if !ok {
			return false, "unknown"
		}
	}
	boolean, ok := value.(bool)
	if !ok {
		return false, "unknown"
	}
	return boolean, "present"
}
func jsonValue(d *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("JSON depth limit")
	}
	token, e := d.Token()
	if e != nil {
		return nil, e
	}
	if delimiter, ok := token.(json.Delim); ok {
		if delimiter != '{' {
			return nil, errors.New("unsupported JSON configuration shape")
		}
		object := map[string]any{}
		for d.More() {
			key, e := d.Token()
			if e != nil {
				return nil, e
			}
			name, ok := key.(string)
			if !ok {
				return nil, errors.New("invalid key")
			}
			if _, exists := object[name]; exists {
				return nil, errors.New("ambiguous duplicate key")
			}
			value, e := jsonValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			object[name] = value
		}
		_, e = d.Token()
		return object, e
	}
	return token, nil
}
func Save(ctx context.Context, dir string, r model.Result) error {
	if e := r.Validate(); e != nil {
		return e
	}
	dir = filepath.Join(dir, "diagnostics")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	unlock, e := filelock.Acquire(ctx, filepath.Join(dir, "write.lock"), false)
	if e != nil {
		return e
	}
	defer unlock()
	history, e := Load(dir)
	if e != nil {
		return e
	}
	history = slices.DeleteFunc(history, func(previous model.Result) bool {
		return previous.Source == r.Source && previous.AdvisoryID == r.AdvisoryID && previous.StartedAt.Equal(r.StartedAt)
	})
	history = append([]model.Result{r}, history...)
	if len(history) > 100 {
		history = history[:100]
	}
	raw, e := json.Marshal(history)
	if e != nil || len(raw) > 2<<20 {
		return errors.New("diagnostic history limit")
	}
	return atomicfile.Write(filepath.Join(dir, "history.json"), raw, 0600)
}
func Load(dir string) ([]model.Result, error) {
	f, e := os.Open(filepath.Join(dir, "history.json"))
	if os.IsNotExist(e) {
		return []model.Result{}, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if e != nil || len(raw) > 2<<20 {
		return nil, errors.New("diagnostic history invalid")
	}
	var results []model.Result
	if e = json.Unmarshal(raw, &results); e != nil || len(results) > 100 {
		return nil, errors.New("diagnostic history invalid")
	}
	for _, r := range results {
		if e := r.Validate(); e != nil {
			return nil, e
		}
	}
	return results, nil
}
