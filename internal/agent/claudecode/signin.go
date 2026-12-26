package claudecode

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent"
)

// The sign-in runs in a tmux session of its own, wide enough for the link to hold on one line.
const (
	openSignIn = `set -eu
tmux kill-session -t =sign-in 2> /dev/null || true
exec tmux new-session -d -s sign-in -x 4000 -y 50 -c "$HOME" bash -c 'BROWSER=/bin/false exec claude auth login --claudeai'`
	readSignIn  = `tmux capture-pane -p -t =sign-in: 2> /dev/null || echo ENDED`
	typeSignIn  = `set -eu; code=$(cat); tmux send-keys -t =sign-in: -l -- "$code"; sleep 1; tmux send-keys -t =sign-in: Enter`
	closeSignIn = `tmux kill-session -t =sign-in 2> /dev/null || true`
)

var (
	often    = time.Second
	patience = time.Minute // for Claude Code
	tidying  = 10 * time.Second
)

// SignIn has the VM's Claude Code sign in with a code that the proxy now takes. It writes a link of its own, which nobody
// opens: a VM that holds the verifier of a link, and then its code, holds the login.
func SignIn(ctx context.Context, run agent.Run, code Code) error {
	if err := run.Script(ctx, nil, openSignIn); err != nil {
		return err
	}
	defer func() { // the VM may never answer, also when whoever waits has given up
		ctx, end := context.WithTimeout(context.WithoutCancel(ctx), tidying)
		defer end()
		_ = run.Script(ctx, nil, closeSignIn)
	}()
	asks := false
	err := until(ctx, run, func(screen string) bool {
		asks = strings.Contains(screen, "/oauth/authorize?")
		return asks
	})
	if err != nil {
		return err
	}
	if !asks {
		return errors.New("claude Code ended without asking for a code")
	}
	if err := run.Script(ctx, strings.NewReader(code.Given+"#given"), typeSignIn); err != nil { // it wants something after a #
		return err
	}
	return until(ctx, run, func(string) bool { return false })
}

// until reads the screen until it holds what is looked for, or until the command ended.
func until(ctx context.Context, run agent.Run, found func(screen string) bool) error {
	ctx, end := context.WithTimeoutCause(ctx, patience, errors.New("claude Code did not go on: the code may be wrong, or too old"))
	defer end()
	for {
		var screen bytes.Buffer
		if err := run(ctx, nil, &limited{&screen, 1 << 20}, "bash", "-c", readSignIn); err != nil {
			return errors.Join(context.Cause(ctx), err)
		}
		if found(screen.String()) || strings.TrimSpace(screen.String()) == "ENDED" {
			return nil
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(often):
		}
	}
}

type limited struct {
	to   io.Writer
	left int
}

func (l *limited) Write(b []byte) (int, error) {
	if l.left -= len(b); l.left < 0 {
		return 0, errors.New("the VM says too much")
	}
	return l.to.Write(b)
}
