//go:build !windows

package sbx

import "syscall"

// apart keeps the Ctrl+C of my terminal from sbx: the CLI decides what an interruption ends.
func apart() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
