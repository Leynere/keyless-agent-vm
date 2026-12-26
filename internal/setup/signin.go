package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
)

// signIn has the owner sign in with a link made here, and gives the VM's Claude Code what stands for the code. Between my
// account and the CLI's, the link goes out by the quarantine folder, and the code comes in by the hand-over one.
func (s *Setup) signIn(ctx context.Context, vm, name string) error {
	file := "sign-in-" + name + ".txt"
	out, in := filepath.Join(s.Quarantine, file), filepath.Join(s.Handover, file)
	for _, old := range []string{out, in} {
		if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	defer os.Remove(out) //nolint:errcheck // the link is of no use any more
	link, verifier := claudecode.NewLink()
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640) //nolint:gosec // my own account reads it
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(f, link)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	s.Say(fmt.Sprintf("Sign in to Claude. Open this link in the browser of your own account (it is also in %s):\n\n%s\n\nThen type the code here, or save it alone in %s", out, link, in))
	code, err := s.code(ctx, in, verifier)
	if err != nil {
		return err
	}
	return s.Logins.SignIn(ctx, vm, code, func() error { return claudecode.SignIn(ctx, s.run(vm), code) })
}

// code waits for the code, typed or handed over.
func (s *Setup) code(ctx context.Context, path, verifier string) (claudecode.Code, error) {
	ctx, end := context.WithCancel(ctx)
	defer end()
	typed := make(chan string)
	if s.Typed != nil {
		go func() { // it stays blocked on the terminal when the code comes by the folder
			for lines := bufio.NewScanner(s.Typed); lines.Scan(); {
				select {
				case typed <- lines.Text():
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return claudecode.Code{}, ctx.Err()
		case line := <-typed:
			if code, ok := claudecode.ReadCode(line, verifier); ok {
				return code, nil
			}
			if line != "" {
				s.Say("That is not a code: copy it whole from the page")
			}
		case <-time.After(often):
			code, ok, err := handedOver(path, verifier)
			if err != nil || ok {
				return code, err
			}
		}
	}
}

var often = time.Second

// handedOver reads the code and deletes its file. One that is not there, or not whole yet, is no error.
func handedOver(path, verifier string) (code claudecode.Code, ok bool, err error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return code, false, nil //nolint:nilerr // not there yet
	}
	f, err := os.Open(path) //nolint:gosec // in the CLI's own hand-over folder
	if err != nil {
		return code, false, nil //nolint:nilerr // it may still be open where it is written
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err := errors.Join(err, f.Close()); err != nil {
		return code, false, err
	}
	if code, ok = claudecode.ReadCode(string(b), verifier); !ok {
		return code, false, nil
	}
	return code, true, os.Remove(path)
}
