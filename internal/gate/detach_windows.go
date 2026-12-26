package gate

import "syscall"

// refused is what a socket answers when no process listens to it, or when there is none (WSAECONNREFUSED).
const refused = syscall.Errno(10061)

// detached gives a process no console: closing the terminal of the command that started it does not end it.
func detached() *syscall.SysProcAttr {
	const noConsole = 0x00000008
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: noConsole | syscall.CREATE_NEW_PROCESS_GROUP}
}
