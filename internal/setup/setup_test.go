package setup

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
	"github.com/Leynere/keyless-agent-vm/internal/config"
)

const (
	page = "https://claude.ai/oauth/authorize?z-of-the-vm"
	good = "abcdefghijklmnopqrstuvwxyz#the-real-state"
)

type fake struct {
	calls  []string
	signed bool
	works  bool // the sign-in
	fail   string
	typed  string
	code   claudecode.Code
}

func (f *fake) call(what string) error {
	f.calls = append(f.calls, what)
	if f.fail != "" && strings.Contains(what, f.fail) {
		return errors.New("failed")
	}
	return nil
}

func (f *fake) Run(_ context.Context, vm string, in io.Reader, out io.Writer, command ...string) error {
	text := strings.Join(command, " ")
	switch {
	case strings.Contains(text, "capture-pane"): // the screen of the sign-in
		_, err := io.WriteString(out, map[bool]string{true: page + "\nPaste the code\n", false: "ENDED\n"}[f.typed == ""])
		return err
	case strings.Contains(text, "send-keys"):
		b, _ := io.ReadAll(in)
		f.typed, f.signed = string(b), f.works
	}
	return f.call("run " + vm + " " + text)
}
func (f *fake) SignedIn(context.Context, string) (bool, error) { return f.signed, nil }
func (f *fake) SignIn(_ context.Context, _ string, code claudecode.Code, during func() error) error {
	f.code = code
	return errors.Join(f.call("open"), during(), f.call("close"))
}

func made(f *fake) *Setup {
	often = time.Millisecond
	return &Setup{VMs: f, Logins: f, Say: func(string) {}, Authority: func(vm string) ([]byte, error) { return []byte("cert of " + vm + "\n"), nil }}
}

func TestPrepare(t *testing.T) {
	f, c := &fake{}, &config.Sandbox{Name: "dev"}
	s := made(f)
	if err := errors.Join(s.Prepare(t.Context(), "a", c), s.Agents(t.Context(), "a", c)); err != nil || len(f.calls) != 1 || !strings.HasSuffix(f.calls[0], " cert of a") {
		t.Errorf("with no agent: %v, %q", err, f.calls)
	}
	c.Agents.ClaudeCode, f.calls = &config.ClaudeCode{}, nil
	if err := s.Prepare(t.Context(), "a", c); err != nil || len(f.calls) != 2 || !strings.Contains(f.calls[1], "claude-code-releases") {
		t.Errorf("%v, %q", err, f.calls)
	}
	f.fail = "update-ca-certificates"
	f.calls = nil
	if err := s.Prepare(t.Context(), "a", c); err == nil || len(f.calls) != 1 {
		t.Errorf("goes on: %v, %q", err, f.calls)
	}
	c.Agents.ClaudeCode.Config = filepath.Join(t.TempDir(), "none")
	f.calls = nil
	if err := s.Prepare(t.Context(), "a", c); err == nil || len(f.calls) != 0 {
		t.Errorf("a folder that is not there: %v, %q", err, f.calls)
	}
}

func TestAgents(t *testing.T) {
	c := &config.Sandbox{Name: "dev", Agents: config.Agents{ClaudeCode: &config.ClaudeCode{}}}
	for _, k := range []struct {
		name  string
		f     fake
		typed bool
		fails bool
	}{
		{"signed in", fake{signed: true}, false, false},
		{"by the folders", fake{works: true}, false, false},
		{"typed", fake{works: true}, true, false},
		{"a code that is refused", fake{}, false, true},
		{"the sign-in does not start", fake{works: true, fail: "auth login"}, false, true},
	} {
		s := made(&k.f)
		s.Quarantine, s.Handover = t.TempDir(), t.TempDir()
		in, out := filepath.Join(s.Handover, "sign-in-dev.txt"), filepath.Join(s.Quarantine, "sign-in-dev.txt")
		if err := os.WriteFile(in, []byte("an-older-code-that-nobody-wants"), 0o600); err != nil {
			t.Fatal(err)
		}
		asked := ""
		if k.typed {
			s.Typed = strings.NewReader("\nshort\n" + good + "\n")
		}
		s.Say = func(text string) {
			if !strings.Contains(text, "Open this link") {
				return
			}
			asked = text
			if !k.typed {
				go func() { // my own account, with the link in hand
					for {
						if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
							break
						}
						time.Sleep(time.Millisecond)
					}
					_ = os.WriteFile(in, []byte("\ufeff"+good+"\r\n"), 0o600)
				}()
			}
		}
		err := s.Agents(t.Context(), "a", c)
		started := slices.ContainsFunc(k.f.calls, func(s string) bool { return strings.Contains(s, "remote-control --name") })
		if (err != nil) != k.fails || started == k.fails {
			t.Errorf("%s: %v, started: %v", k.name, err, started)
		}
		if k.f.typed != "" {
			sum := sha256.Sum256([]byte(k.f.code.Verifier))
			ours := "https://claude.ai/oauth/authorize?z-" + base64.RawURLEncoding.EncodeToString(sum[:])
			if k.f.typed != k.f.code.Given+"#given" || k.f.code.Real+"#"+k.f.code.State != good || !strings.Contains(asked, ours) || strings.Contains(asked, page) || !slices.Contains(k.f.calls, "close") {
				t.Errorf("%s: %q, %q, %q", k.name, k.f.typed, asked, k.f.calls)
			}
			if !strings.Contains(k.f.calls[len(k.f.calls)-map[bool]int{true: 2, false: 3}[k.fails]], "kill-session") {
				t.Errorf("%s: its session is left: %q", k.name, k.f.calls)
			}
		}
		if all := strings.Join(k.f.calls, " "); k.f.code.Real != "" && (strings.Contains(all+k.f.typed, k.f.code.Real) || strings.Contains(all+k.f.typed, k.f.code.Verifier)) {
			t.Errorf("%s: the VM gets the owner's code: %s", k.name, all)
		}
		if left, _ := filepath.Glob(filepath.Join(s.Quarantine, "*")); len(left) != 0 {
			t.Errorf("%s: left: %v", k.name, left)
		}
		if _, err := os.Stat(in); err == nil && k.f.code.Real != "" {
			t.Errorf("%s: the code is left in its folder", k.name)
		}
	}
}

func TestInstructions(t *testing.T) {
	c := &config.Sandbox{Name: "dev", Network: config.Network{Mode: "restricted", Write: []config.Write{{Host: "gitlab.com"}, {Host: "a.example", Any: true}}}}
	got := string(instructions(c, []byte("my rules")))
	for _, want := range []string{"`dev`", "`gitlab.com`: `git fetch` only", "`a.example`: any write", "\n\nmy rules"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %s", want, got)
		}
	}
	c.Network = config.Network{Mode: "open"}
	if got := string(instructions(c, nil)); !strings.Contains(got, "network is open") || strings.Contains(got, "refused, except") {
		t.Error(got)
	}
	c.Agents.ClaudeCode = &config.ClaudeCode{}
	c.Instructions = filepath.Join(t.TempDir(), "rules.md")
	if _, err := Read(c); err == nil {
		t.Error("a file that is not there is accepted")
	}
	if err := os.WriteFile(c.Instructions, make([]byte, maxInstructions+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(c); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Error(err)
	}
}
