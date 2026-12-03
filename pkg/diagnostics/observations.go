package diagnostics

import (
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strings"
)

var release = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){0,7}((alpha|beta|rc)[0-9]{1,5})?$`)

func validRelative(p string) bool {
	return p != "" && len(p) <= 256 && !path.IsAbs(p) && path.Clean(p) == p && p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsAny(p, "\x00\r\n\\")
}
func validateObservation(c Check) error {
	bad := errors.New("invalid v2 diagnostic observation")
	if c.Purpose != "version" && c.Purpose != "configuration" && c.Purpose != "indicator" && !(c.Purpose == "context" && c.Kind == "credential_approvals") {
		return bad
	}
	if c.MinimumVersion() == 3 {
		return validateMetadataObservation(c)
	}
	if len(c.Locations) != 0 || len(c.Values) != 0 || len(c.FixedBuilds) != 0 || c.Pattern != "" || len(c.Arguments) != 0 || c.ReleasePattern != "" || c.Module != "" {
		return bad
	}
	if len(c.Keys) != 0 || c.Port != 0 || c.Protocol != "" {
		return bad
	}
	if c.Kind != "workspace_file_md5" && len(c.Hashes) != 0 {
		return bad
	}
	if c.Kind != "installed_version" && c.Kind != "extension_version" && len(c.Versions) != 0 {
		return bad
	}
	switch c.Kind {
	case "workspace_file_md5":
		if c.Purpose != "indicator" || !validRelative(c.Path) || c.Equals != "" || len(c.Ranges) != 0 || len(c.Hashes) == 0 || len(c.Hashes) > 32 {
			return bad
		}
		for _, hash := range c.Hashes {
			b, e := hex.DecodeString(hash)
			if e != nil || len(b) != 16 {
				return bad
			}
		}
	case "installed_version", "extension_version":
		if c.Purpose != "version" || (len(c.Ranges) == 0) == (len(c.Versions) == 0) || len(c.Ranges) > 16 || len(c.Versions) > 16 {
			return bad
		}
		for _, v := range c.Versions {
			if !release.MatchString(v) {
				return bad
			}
		}
		if c.Kind == "installed_version" {
			if c.Path != "" || !(strings.HasPrefix(c.Equals, "application:") || strings.HasPrefix(c.Equals, "package:")) || !identifier.MatchString(c.Equals) {
				return bad
			}
		} else if !validRelative(c.Path) || !identifier.MatchString(c.Equals) {
			return bad
		}
		for _, r := range c.Ranges {
			if !release.MatchString(r.Introduced) || !release.MatchString(r.Fixed) {
				return bad
			}
		}
	case "user_file_contains", "workspace_file_contains", "user_file_sha256":
		if c.Purpose == "version" || !validRelative(c.Path) || len(c.Ranges) != 0 || c.Equals == "" || len(c.Equals) > 256 || strings.ContainsAny(c.Equals, "\x00\r\n") {
			return bad
		}
		if c.Kind == "user_file_sha256" {
			b, e := hex.DecodeString(c.Equals)
			if e != nil || len(b) != 32 {
				return bad
			}
		}
	default:
		return errors.New("unsupported v2 diagnostic operation")
	}
	return nil
}

// MinimumVersion makes new observers an additive signed capability, never an
// operation an old client is expected to execute.
func (c Check) MinimumVersion() int {
	switch c.Kind {
	case "java_runtime_build", "jks_subjects", "metadata_version", "isolated_cli_version", "credential_destinations", "credential_approvals", "chromium_crlset", "runtime_overrides":
		return 3
	}
	return 2
}
func validateMetadataObservation(c Check) error {
	bad := errors.New("invalid v3 metadata observation")
	if c.Path != "" || c.Equals != "" || c.Port != 0 || c.Protocol != "" || len(c.Hashes) != 0 || len(c.Versions) != 0 || len(c.Locations) == 0 || len(c.Locations) > 16 {
		return bad
	}
	for _, l := range c.Locations {
		if !validRelative(l.Path) || len(strings.Split(l.Path, "/")) > 16 || strings.ContainsAny(l.Path, "?[]") {
			return bad
		}
		if l.Root != "home" && l.Root != "system" && l.Root != "workspace" && !(strings.HasPrefix(l.Root, "application:") && identifier.MatchString(l.Root)) && !(strings.HasPrefix(l.Root, "application_prefix:") && identifier.MatchString(l.Root) && strings.HasSuffix(l.Root, ".")) && !(strings.HasPrefix(l.Root, "application_profile:") && identifier.MatchString(l.Root) && strings.HasSuffix(l.Root, ".")) {
			return bad
		}
	}
	if c.Kind != "isolated_cli_version" && (len(c.Arguments) > 0 || c.Pattern != "" || c.ReleasePattern != "" || c.Module != "") {
		return bad
	}
	if c.Kind != "java_runtime_build" && len(c.FixedBuilds) > 0 {
		return bad
	}
	if c.Kind != "jks_subjects" && c.Kind != "chromium_crlset" && len(c.Values) > 0 {
		return bad
	}
	if c.Kind != "metadata_version" && c.Kind != "runtime_overrides" && len(c.Keys) > 0 {
		return bad
	}
	if c.Kind != "metadata_version" && c.Kind != "isolated_cli_version" && len(c.Ranges) > 0 {
		return bad
	}
	switch c.Kind {
	case "java_runtime_build":
		if c.Purpose != "version" || len(c.FixedBuilds) == 0 || len(c.FixedBuilds) > 16 {
			return bad
		}
		for _, v := range c.FixedBuilds {
			if !regexp.MustCompile(`^[0-9.]+(?:\+[0-9]+-)?b[0-9]+\.[0-9]+$`).MatchString(v) {
				return bad
			}
		}
	case "jks_subjects", "chromium_crlset":
		if c.Purpose != "configuration" || len(c.Values) == 0 || len(c.Values) > 16 {
			return bad
		}
		for _, v := range c.Values {
			if len(v) < 1 || len(v) > 128 || strings.ContainsAny(v, "\x00\r\n") {
				return bad
			}
		}
	case "metadata_version":
		if c.Purpose != "version" || len(c.Keys) == 0 || len(c.Keys) > 8 || len(c.Ranges) == 0 || len(c.Ranges) > 16 {
			return bad
		}
		for _, k := range c.Keys {
			if !identifier.MatchString(k) {
				return bad
			}
		}
	case "isolated_cli_version":
		if c.Purpose != "version" || len(c.Ranges) == 0 || len(c.Ranges) > 16 || len(c.Arguments) != 1 || (c.Arguments[0] != "--version" && c.Arguments[0] != "version") || len(c.Pattern) > 256 {
			return bad
		}
		r, e := regexp.Compile(c.Pattern)
		if len(c.ReleasePattern) > 256 || len(c.Module) > 256 {
			return bad
		}
		if c.ReleasePattern != "" {
			if _, err := regexp.Compile(c.ReleasePattern); err != nil {
				return bad
			}
		}
		if e != nil || r.NumSubexp() != 1 {
			return bad
		}
	case "runtime_overrides":
		if c.Purpose != "configuration" || len(c.Keys) == 0 || len(c.Keys) > 8 {
			return bad
		}
		for _, k := range c.Keys {
			if !identifier.MatchString(k) {
				return bad
			}
		}
	case "credential_destinations":
		if c.Purpose != "configuration" {
			return bad
		}
	case "credential_approvals":
		if c.Purpose != "context" {
			return bad
		}
	default:
		return bad
	}
	for _, r := range c.Ranges {
		if !release.MatchString(r.Introduced) || !release.MatchString(r.Fixed) {
			return bad
		}
	}
	return nil
}
