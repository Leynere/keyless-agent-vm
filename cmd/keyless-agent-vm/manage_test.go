package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/gate"
	"github.com/Leynere/keyless-agent-vm/internal/manifest"
	"github.com/Leynere/keyless-agent-vm/internal/runtime/sbx"
	"github.com/Leynere/keyless-agent-vm/internal/sandbox"
)

// Each package says what it gives, and the command puts them together.
var (
	_ commands      = (*sandbox.Manager)(nil)
	_ sandbox.Proxy = (*gate.Gate)(nil)
	_               = sbx.Version
)

// said records what the commands ask for.
type said struct {
	calls []string
	fails error
}

func (s *said) call(args ...any) error {
	s.calls = append(s.calls, strings.TrimSuffix(fmt.Sprintln(args...), "\n"))
	return s.fails
}
func (s *said) Create(_ context.Context, n string) error { return s.call("create", n) }
func (s *said) Start(_ context.Context, n string) error  { return s.call("start", n) }
func (s *said) Stop(_ context.Context, n string) error   { return s.call("stop", n) }
func (s *said) Resume(_ context.Context, n string) error { return s.call("resume", n) }
func (s *said) Terminal(_ context.Context, n string, c ...string) error {
	return s.call("shell", n, len(c))
}
func (s *said) Destroy(_ context.Context, n string, f bool) error { return s.call("destroy", n, f) }
func (s *said) Rebuild(_ context.Context, n string, f bool) error { return s.call("rebuild", n, f) }
func (s *said) CopyIn(_ context.Context, n, f string) error       { return s.call("in", n, f) }
func (s *said) CopyOut(_ context.Context, n, p string) (string, error) {
	return "/quarantine/x", s.call("out", n, p)
}
func (s *said) List(context.Context) ([]sandbox.Status, error) {
	left := []manifest.Resource{{Kind: "vm", ID: "a"}, {Kind: "proxy", ID: "a"}}
	return []sandbox.Status{{VM: "kav-lost", State: "running", Left: left[:1]}, {Name: "dev", VM: "a", State: "stopped", Created: time.Now(), Left: left}}, s.fails
}

func TestParse(t *testing.T) {
	for _, c := range []struct{ line, call, says string }{
		{"create dev", "create dev", "dev: created"},
		{"start dev", "start dev", "started"},
		{"stop dev", "stop dev", "stopped"},
		{"resume dev", "resume dev", "open again"},
		{"shell dev", "shell dev 0", ""},
		{"attach dev", "shell dev 4", ""},
		{"destroy dev", "destroy dev false", "destroyed"},
		{"destroy --force dev", "destroy dev true", "destroyed"},
		{"destroy dev --force", "destroy dev true", "destroyed"},
		{"rebuild dev", "rebuild dev false", "made again"},
		{"rebuild --force dev", "rebuild dev true", "made again"},
		{"cp in dev a.txt", "in dev a.txt", "~/inbox/a.txt"},
		{"cp out dev -x", "out dev -x", "/quarantine/x"},
	} {
		words := strings.Fields(c.line)
		do := parse(words[0], words[1:])
		if do == nil {
			t.Errorf("%s: not understood", c.line)
			continue
		}
		m, out := &said{}, &strings.Builder{}
		if err := do(t.Context(), m, out); err != nil || len(m.calls) != 1 || m.calls[0] != c.call || !strings.Contains(out.String(), c.says) {
			t.Errorf("%s: %v, %q, %q", c.line, err, m.calls, out)
		}
		m, out = &said{fails: errors.New("no")}, &strings.Builder{}
		if err := do(t.Context(), m, out); err == nil || out.Len() != 0 {
			t.Errorf("%s: says %q, and it failed", c.line, out)
		}
	}
	for _, line := range []string{"create", "create a b", "create --force a", "stop --force a", "stop -a", "destroy", "destroy --force", "destroy --forced a", "list a", "cp", "cp in dev", "cp up dev a", "cp in dev a b", "delete a", "start --help"} {
		words := strings.Fields(line)
		if parse(words[0], words[1:]) != nil {
			t.Errorf("%s: understood", line)
		}
	}
}

func TestList(t *testing.T) {
	out, failed := &strings.Builder{}, errors.New("one is not read")
	if err := list(t.Context(), &said{fails: failed}, out); !errors.Is(err, failed) {
		t.Error(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "(kav-lost, unknown)") || !strings.Contains(lines[2], "vm, proxy") {
		t.Errorf("%s", out)
	}
}

// configs makes a configs folder, and gives it with its settings.
func configs(t *testing.T) (dir, text string) {
	t.Helper()
	example, err := os.ReadFile("../../examples/settings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	text = strings.ReplaceAll(string(example), "/srv/kavm/configs", filepath.ToSlash(dir))
	text = strings.ReplaceAll(text, "/srv", filepath.VolumeName(dir)+"/srv")
	if err := os.WriteFile(filepath.Join(dir, "settings.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, text
}

func TestSettings(t *testing.T) {
	dir, text := configs(t)
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "settings.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for folder, says := range map[string]string{dir: "", other: "not the folder", "": configsVariable, "configs": configsVariable, filepath.Join(dir, "none"): "settings.yaml"} {
		t.Setenv(configsVariable, folder)
		if _, err := settings(); (err == nil) != (says == "") || err != nil && !strings.Contains(err.Error(), says) {
			t.Errorf("%q: %v", folder, err)
		}
	}
}

// What the commands are made of. Nothing runs: sbx is an empty file.
func TestManager(t *testing.T) {
	dir, _ := configs(t)
	bin, own := t.TempDir(), t.TempDir()
	for _, name := range []string{"sbx", "sbx.exe"} {
		if err := os.WriteFile(filepath.Join(bin, name), nil, 0o700); err != nil { //nolint:gosec // it is found as a program
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{configsVariable: dir, "PATH": bin, "LOCALAPPDATA": own, "XDG_CONFIG_HOME": own, "HOME": own} {
		t.Setenv(name, value)
	}
	m, err := manager()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.Dir, own) || !slices.Equal(m.Transcripts, []string{".claude/projects"}) || m.Prepare == nil || m.Agents == nil || m.Warn == nil {
		t.Errorf("%+v", m)
	}
	if p := m.Patience; min(p.Start, p.Check, p.Collect, p.Stop) < 2*time.Minute {
		t.Errorf("%+v", p)
	}
	for _, kind := range []string{sandbox.ProxyKind, sandbox.ClaudeKind} {
		if undo := m.Undo[kind]; undo == nil || undo(t.Context(), "../x") == nil { // no such name: whoever looks for it says so
			t.Errorf("%s: nothing deletes it", kind)
		}
	}
	c := &config.Sandbox{Name: "dev", Network: config.Network{Mode: "restricted"}, Agents: config.Agents{ClaudeCode: &config.ClaudeCode{}}}
	if m.Accept == nil || m.Accept(c) != nil {
		t.Fatal("refuses a good config")
	}
	c.Network.Write = []config.Write{{Host: "api.anthropic.com", Any: true}}
	if m.Accept(c) == nil {
		t.Error("any write to the host of the agents' logins")
	}
	c.Network.Write = nil
	c.Agents.ClaudeCode.Config = filepath.Join(dir, "none")
	if m.Accept(c) == nil {
		t.Error("a setup folder that is not there")
	}
}
