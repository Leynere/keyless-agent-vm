package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWindow(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("needs tmux")
	}
	home, err := os.MkdirTemp("", "kav") // short: tmux makes a socket in it
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home+"/work", 0o700); err != nil {
		t.Fatal(err)
	}
	run := Run(func(ctx context.Context, in io.Reader, out io.Writer, command ...string) error {
		c := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // the script under test
		var said bytes.Buffer
		c.Stdin, c.Stdout, c.Stderr = in, out, &said
		c.Env = []string{"HOME=" + home, "TMUX_TMPDIR=" + home, "PATH=" + os.Getenv("PATH")}
		if err := c.Run(); err != nil {
			return errors.New(err.Error() + ": " + said.String())
		}
		return nil
	})
	t.Cleanup(func() {
		_ = run(context.WithoutCancel(t.Context()), nil, io.Discard, "tmux", "kill-server")
		_ = os.RemoveAll(home)
	})
	for range 2 { // the second time, both run already
		for _, name := range []string{"one", "two"} {
			if err := run.Window(t.Context(), name, `echo "$1" >> "$PWD/$1"; sleep 60`, name+" $HOME"); err != nil {
				t.Fatal(err)
			}
		}
	}
	var out bytes.Buffer
	if err := run(t.Context(), nil, &out, "tmux", "list-windows", "-t", Attach()[3], "-F", "#W"); err != nil || strings.Join(strings.Fields(out.String()), " ") != "one two" {
		t.Errorf("%v, windows: %q", err, out.String())
	}
	out.Reset()
	if err := run(t.Context(), nil, &out, "bash", "-c", `for i in $(seq 50); do [ -s "$HOME/work/two \$HOME" ] && break; sleep 0.1; done; cat "$HOME"/work/*`); err != nil || out.String() != "one $HOME\ntwo $HOME\n" {
		t.Errorf("%v, %q", err, out.String())
	}
}
