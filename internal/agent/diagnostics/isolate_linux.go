//go:build linux

package diagnostics

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// Bubblewrap supplies read-only mounts and independent user/PID/network/IPC
// namespaces. Seccomp also denies socket creation/connection, including Unix
// sockets visible through a read-only mount, and io_uring network bypasses.
func isolatedCommand(ctx context.Context, path string, args []string) (*exec.Cmd, func(), error) {
	if _, e := os.Stat("/usr/bin/bwrap"); e != nil {
		return nil, nil, errors.New("read-only isolation requires bubblewrap")
	}
	arch := uint32(0)
	switch runtime.GOARCH {
	case "amd64":
		arch = 0xc000003e
	case "arm64":
		arch = 0xc00000b7
	default:
		return nil, nil, errors.New("unsupported isolation architecture")
	}
	type instruction struct {
		Code   uint16
		JT, JF uint8
		K      uint32
	}
	program := []instruction{{0x20, 0, 0, 4}, {0x15, 1, 0, arch}, {0x06, 0, 0, 0x80000000}, {0x20, 0, 0, 0}}
	deny := []uint32{syscall.SYS_SOCKET, syscall.SYS_SOCKETPAIR, syscall.SYS_CONNECT, syscall.SYS_DUP, syscall.SYS_DUP3, syscall.SYS_FCNTL, syscall.SYS_IOCTL, syscall.SYS_SENDFILE, syscall.SYS_SPLICE, syscall.SYS_TEE, syscall.SYS_VMSPLICE, 425, 436}
	if runtime.GOARCH == "amd64" {
		deny = append(deny, 33, 326)
	} else {
		deny = append(deny, 285)
	} // dup2/copy_file_range ABI
	for _, nr := range deny {
		program = append(program, instruction{0x15, 0, 1, nr}, instruction{0x06, 0, 0, 0x50001})
	}
	// Only the original stdout/stderr pipes may receive writes. Freeze their
	// descriptors above; otherwise a host FIFO could be writable on a RO mount.
	for _, nr := range []uint32{syscall.SYS_WRITE, syscall.SYS_WRITEV} {
		program = append(program, instruction{0x15, 0, 4, nr}, instruction{0x20, 0, 0, 16}, instruction{0x25, 0, 1, 2}, instruction{0x06, 0, 0, 0x50001}, instruction{0x06, 0, 0, 0x7fff0000})
	}
	program = append(program, instruction{0x15, 0, 4, syscall.SYS_CLOSE}, instruction{0x20, 0, 0, 16}, instruction{0x25, 1, 0, 2}, instruction{0x06, 0, 0, 0x50001}, instruction{0x06, 0, 0, 0x7fff0000})
	program = append(program, instruction{0x06, 0, 0, 0x7fff0000})
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, program)
	reader, writer, e := os.Pipe()
	if e != nil {
		return nil, nil, e
	}
	if _, e = writer.Write(b.Bytes()); e != nil {
		reader.Close()
		writer.Close()
		return nil, nil, e
	}
	writer.Close()
	a := []string{"--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--ro-bind", "/", "/", "--tmpfs", "/tmp", "--proc", "/proc", "--dev", "/dev", "--chdir", "/tmp", "--clearenv", "--seccomp", "3", "--", path}
	a = append(a, args...)
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", a...)
	cmd.ExtraFiles = []*os.File{reader}
	return cmd, func() { reader.Close() }, nil
}
