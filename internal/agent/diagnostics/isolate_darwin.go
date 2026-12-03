//go:build darwin

package diagnostics

import (
	"context"
	"os/exec"
)

func isolatedCommand(ctx context.Context, path string, args []string) (*exec.Cmd, func(), error) {
	profile := `(version 1)(deny default)(allow file-read*)(allow file-write* (literal "/dev/null"))(allow process-exec)(allow sysctl-read)`
	a := append([]string{"-p", profile, path}, args...)
	return exec.CommandContext(ctx, "/usr/bin/sandbox-exec", a...), func() {}, nil
}
