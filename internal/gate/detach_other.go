//go:build !windows

package gate

import "syscall"

// refused is what a socket answers when no process listens to it.
const refused = syscall.ECONNREFUSED

// detached gives a process a session of its own: closing the terminal of the command that started it does not end it.
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
