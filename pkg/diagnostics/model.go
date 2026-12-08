// Package diagnostics defines the v1 signed read-only diagnostic contract.
package diagnostics

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"shixpeer.com/ward/pkg/warninglists"
	"strings"
	"time"
)

const Version = 3

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+@~-]{0,255}$`)

type Policy struct {
	Version int      `json:"version"`
	Recipes []Recipe `json:"recipes"`
}
type Recipe struct {
	ID          string   `json:"id"`
	Revision    int      `json:"revision"`
	Source      string   `json:"source"`
	AdvisoryIDs []string `json:"advisory_ids"`
	Platforms   []string `json:"platforms"`
	Summary     string   `json:"summary"`
	Checks      []Check  `json:"checks"`
}
type Location struct {
	Root string `json:"root"`
	Path string `json:"path"`
}
type Check struct {
	ReleasePattern string     `json:"release_pattern,omitempty"`
	Module         string     `json:"module,omitempty"`
	Locations      []Location `json:"locations,omitempty"`
	Values         []string   `json:"values,omitempty"`
	FixedBuilds    []string   `json:"fixed_builds,omitempty"`
	Pattern        string     `json:"pattern,omitempty"`
	Arguments      []string   `json:"arguments,omitempty"`

	Versions []string `json:"versions,omitempty"`
	Hashes   []string `json:"hashes,omitempty"`
	// Purpose keeps a version match, a configuration warning and an IOC independent.
	Purpose string         `json:"purpose,omitempty"`
	Ranges  []VersionRange `json:"ranges,omitempty"`
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	// Values are arguments to typed observers, never shell commands or expressions.
	Equals   string   `json:"equals,omitempty"`
	Path     string   `json:"path,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	Port     int      `json:"port,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
}
type VersionRange struct {
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed"`
}

func (p *Policy) Validate() error {
	if p == nil {
		return nil
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 128<<10 || (p.Version != 1 && p.Version != 2 && p.Version != Version) || len(p.Recipes) > 128 {
		return errors.New("unsupported diagnostic policy or limits")
	}
	seen := map[string]bool{}
	for _, r := range p.Recipes {
		if !identifier.MatchString(r.ID) || seen[r.ID] || r.Revision < 1 || !identifier.MatchString(r.Source) || len(r.AdvisoryIDs) == 0 || len(r.AdvisoryIDs) > 16 || len(r.Platforms) == 0 || len(r.Platforms) > 2 || len(r.Checks) == 0 || len(r.Checks) > 8 || r.Summary == "" || len(r.Summary) > 512 {
			return errors.New("invalid diagnostic recipe")
		}
		seen[r.ID] = true
		for _, id := range r.AdvisoryIDs {
			if !identifier.MatchString(id) {
				return errors.New("invalid diagnostic advisory ID")
			}
		}
		for _, platform := range r.Platforms {
			if platform != "linux" && platform != "darwin" {
				return errors.New("unsupported diagnostic platform")
			}
		}
		checks := map[string]bool{}
		v2 := r.Checks[0].Purpose != ""
		for _, c := range r.Checks {
			if (c.Purpose != "") != v2 {
				return errors.New("mixed diagnostic recipe contracts")
			}
			if !identifier.MatchString(c.ID) || checks[c.ID] {
				return errors.New("invalid diagnostic check ID")
			}
			checks[c.ID] = true
			if p.Version >= 2 && c.Purpose != "" {
				if c.MinimumVersion() > p.Version {
					return errors.New("unsupported observer version")
				}
				if err := validateObservation(c); err != nil {
					return err
				}
				continue
			}
			if c.Purpose != "" || len(c.Ranges) != 0 || len(c.Hashes) != 0 || len(c.Versions) != 0 || len(c.Locations) != 0 || len(c.Values) != 0 || len(c.FixedBuilds) != 0 || c.Pattern != "" || len(c.Arguments) != 0 {
				return errors.New("v2 observation in v1 policy")
			}
			switch c.Kind {
			case "host_architecture":
				if !identifier.MatchString(c.Equals) || c.Path != "" || len(c.Keys) != 0 || c.Port != 0 || c.Protocol != "" {
					return errors.New("invalid architecture check")
				}
			case "listener":
				if c.Port < 1 || c.Port > 65535 || (c.Protocol != "tcp" && c.Protocol != "udp") || c.Equals != "" || c.Path != "" || len(c.Keys) != 0 {
					return errors.New("invalid listener check")
				}
			case "component_binary_bits":
				if (c.Equals != "32" && c.Equals != "64") || c.Path == "" || path.IsAbs(c.Path) || path.Clean(c.Path) != c.Path || strings.HasPrefix(c.Path, "../") || c.Path == ".." || len(c.Path) > 256 || strings.ContainsAny(c.Path, "\x00\r\n") || len(c.Keys) != 0 || c.Port != 0 || c.Protocol != "" {
					return errors.New("invalid component binary check")
				}
			case "json_boolean":
				if !strings.HasPrefix(c.Path, "/etc/") || path.Clean(c.Path) != c.Path || strings.ContainsAny(c.Path, "\x00\r\n") || !strings.HasSuffix(c.Path, ".json") || len(c.Path) > 256 || len(c.Keys) == 0 || len(c.Keys) > 8 || (c.Equals != "true" && c.Equals != "false") || c.Port != 0 || c.Protocol != "" {
					return errors.New("invalid bounded JSON configuration check")
				}
				for _, k := range c.Keys {
					if !identifier.MatchString(k) {
						return errors.New("invalid JSON key")
					}
				}
			default:
				return errors.New("unsupported diagnostic operation")
			}
		}
	}
	return nil
}
func LoadPolicy(file string) (*Policy, error) {
	if file == "" {
		return nil, nil
	}
	f, e := os.Open(file)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, (128<<10)+1))
	if e != nil || len(raw) > 128<<10 {
		return nil, errors.New("diagnostic policy exceeds limit")
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	var p Policy
	if e = d.Decode(&p); e != nil {
		return nil, e
	}
	if e = d.Decode(new(any)); e != io.EOF {
		return nil, errors.New("trailing diagnostic policy data")
	}
	return &p, p.Validate()
}

type Evidence struct {
	WarningContext *warninglists.Result `json:"warning_context,omitempty"`
	Observed       string               `json:"observed,omitempty"`
	CheckID        string               `json:"check_id"`
	Kind           string               `json:"kind"`
	Status         string               `json:"status"`
	Detail         string               `json:"detail"`
}
type MatchedComponent struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	Origin    string `json:"origin"`
	Status    string `json:"status"`
}
type Result struct {
	Scope               string             `json:"scope,omitempty"`
	VersionStatus       string             `json:"version_status,omitempty"`
	ConfigurationStatus string             `json:"configuration_status,omitempty"`
	Components          []MatchedComponent `json:"components,omitempty"`
	OmittedMatches      int                `json:"omitted_matches,omitempty"`
	Version             int                `json:"version"`
	Source              string             `json:"source"`
	AdvisoryID          string             `json:"advisory_id"`
	PublicationRevision int64              `json:"publication_revision"`
	StartedAt           time.Time          `json:"started_at"`
	FinishedAt          time.Time          `json:"finished_at"`
	Status              string             `json:"status"`
	Summary             string             `json:"summary"`
	Matches             int                `json:"matches"`
	Review              int                `json:"review"`
	CoverageGaps        int                `json:"coverage_gaps"`
	RecipeID            string             `json:"recipe_id,omitempty"`
	RecipeRevision      int                `json:"recipe_revision,omitempty"`
	Evidence            []Evidence         `json:"evidence"`
	Compromise          string             `json:"compromise"`
}

var cveIdentity = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func ValidCVE(id string) bool { return cveIdentity.MatchString(id) }

func ValidIdentity(source, id string) bool {
	return identifier.MatchString(source) && identifier.MatchString(id)
}

func (r Result) Validate() error {
	if len(r.Scope) > 1024 || len(r.Components) > 32 || r.OmittedMatches < 0 || (r.Version != 1 && r.Version != 2) || !ValidIdentity(r.Source, r.AdvisoryID) || r.StartedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) || r.FinishedAt.IsZero() || len(r.Evidence) > 10 || len(r.Summary) > 512 || r.Matches < 0 || r.Review < 0 || r.CoverageGaps < 0 {
		return errors.New("invalid diagnostic result")
	}
	if r.Version == 1 && (r.Compromise != "not_checked" || r.VersionStatus != "" || r.ConfigurationStatus != "") {
		return errors.New("v2 assessment in v1 result")
	}
	if r.Version == 2 {
		switch r.Compromise {
		case "not_checked", "unknown", "indicators_observed", "indicators_not_observed", "present", "absent":
		default:
			return errors.New("invalid indicator assessment")
		}
		// present/absent are accepted when reading early local v2 development history.
		for _, v := range []string{r.VersionStatus, r.ConfigurationStatus} {
			if v != "not_checked" && v != "present" && v != "absent" && v != "unknown" {
				return errors.New("invalid assessment")
			}
		}
	}
	switch r.Status {
	case "failed", "inconclusive", "needs_review", "not_observed", "condition_not_observed", "conditions_observed":
	case "vulnerable_version", "indicators_observed":
		if r.Version != 2 {
			return errors.New("v2 outcome in v1 result")
		}
	default:
		return errors.New("unknown diagnostic outcome")
	}
	for _, c := range r.Components {
		if len(c.Component) > 256 || len(c.Version) > 128 || len(c.Origin) > 512 || (c.Status != "affected" && c.Status != "review") {
			return errors.New("diagnostic component limit")
		}
	}
	for _, e := range r.Evidence {
		if e.WarningContext != nil {
			if err := e.WarningContext.Validate(); err != nil {
				return err
			}
		}
		if len(e.Observed) > 128 || strings.ContainsAny(e.Observed, "\x00\r\n") || len(e.Detail) > 512 || len(e.CheckID) > 256 || len(e.Kind) > 64 {
			return errors.New("diagnostic evidence limit")
		}
	}
	return nil
}

// Progress reports completed observations, never estimated/fabricated check results.
type Progress struct {
	Type   string  `json:"type"`
	ID     string  `json:"id,omitempty"`
	Kind   string  `json:"kind,omitempty"`
	Status string  `json:"status,omitempty"`
	Detail string  `json:"detail,omitempty"`
	Result *Result `json:"result,omitempty"`
}
