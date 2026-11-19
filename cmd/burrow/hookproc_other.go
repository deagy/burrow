//go:build !unix

package main

import (
	"os/exec"
	"syscall"
)

// hookSysProcAttr: process groups are a unix concept, so there is no
// attribute to set off unix (nil keeps exec's default). TUN itself is
// unsupported there — tun.Open returns ErrUnsupported — so this exists to
// keep the CLI compiling on Windows, not to run the packet plane (X5, L4-12).
func hookSysProcAttr() *syscall.SysProcAttr { return nil }

// killHookGroup falls back to killing the direct child: without a process
// group there is no wider tree this call could signal.
func killHookGroup(c *exec.Cmd) error {
	return c.Process.Kill()
}
