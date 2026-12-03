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
	if c.Purpose != "version" && c.Purpose != "configuration" && c.Purpose != "indicator" {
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
