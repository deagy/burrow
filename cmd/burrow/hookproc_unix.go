//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// hookSysProcAttr puts the hook child in its own process group so a timeout
// can kill the whole tree, not just the direct /bin/sh child (M/W6e). The
// attribute is a unix ABI concept: on platforms without process groups the
// sibling stub in hookproc_other.go is a no-op (X5, L4-12).
func hookSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killHookGroup SIGKILLs the hook child's entire process group (negative
// pid). The default exec Cancel only signals the direct child, which a
// trapped-TERM shell ignores and whose forked children would survive.
func killHookGroup(c *exec.Cmd) error {
	return syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
}
