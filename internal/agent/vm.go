package agent

import (
	"context"
	"io"
)

// Run runs a command in a VM, as runtime.Runtime's own does.
type Run func(ctx context.Context, in io.Reader, out io.Writer, command ...string) error

// Script runs a bash script in the VM, each argument passed as it is.
func (r Run) Script(ctx context.Context, in io.Reader, script string, args ...string) error {
	return r(ctx, in, io.Discard, append([]string{"bash", "-c", script, "bash"}, args...)...)
}

// window gives an agent its window in the tmux session that attach opens. One that runs is left at its work.
const window = `set -eu
if ! tmux has-session -t =agents 2> /dev/null; then exec tmux new-session -d -s agents -n "$1" -c "$HOME/work" "${@:2}"; fi
tmux list-windows -t =agents -F '#W' | grep -qxF -- "$1" || exec tmux new-window -d -t =agents: -n "$1" -c "$HOME/work" "${@:2}"`

// Window runs a bash script in the agent's window, with nobody attached.
func (r Run) Window(ctx context.Context, name, script string, args ...string) error {
	return r.Script(ctx, nil, window, append([]string{name, "bash", "-c", script, "bash"}, args...)...)
}

// Attach is the command of a terminal on that session.
func Attach() []string { return []string{"tmux", "attach-session", "-t", "=agents"} }
