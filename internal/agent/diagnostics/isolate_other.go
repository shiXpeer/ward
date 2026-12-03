//go:build !darwin && !linux

package diagnostics

import (
	"context"
	"errors"
	"os/exec"
)

func isolatedCommand(context.Context, string, []string) (*exec.Cmd, func(), error) {
	return nil, nil, errors.New("read-only isolation unavailable")
}
