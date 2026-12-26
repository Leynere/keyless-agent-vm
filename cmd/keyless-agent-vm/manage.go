package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/gate"
	"github.com/Leynere/keyless-agent-vm/internal/runtime/sbx"
	"github.com/Leynere/keyless-agent-vm/internal/sandbox"
	"github.com/Leynere/keyless-agent-vm/internal/setup"
	"github.com/Leynere/keyless-agent-vm/internal/values"
)

// commands is what the CLI asks of the lifecycle: *sandbox.Manager.
type commands interface {
	Create(ctx context.Context, name string) error
	Start(ctx context.Context, name string) error
	Stop(ctx context.Context, name string) error
	Resume(ctx context.Context, name string) error
	Terminal(ctx context.Context, name string, command ...string) error
	Destroy(ctx context.Context, name string, force bool) error
	Rebuild(ctx context.Context, name string, force bool) error
	List(ctx context.Context) ([]sandbox.Status, error)
	CopyIn(ctx context.Context, name, file string) error
	CopyOut(ctx context.Context, name, path string) (string, error)
}

const (
	configsVariable = "KEYLESS_AGENT_VM_CONFIGS"
	serve           = "serve-proxy" // the command that runs a sandbox's proxy
	shared          = "run"         // in the CLI's own folder: what a command and the proxies that it starts both read
)

// settings reads settings.yaml in the configs folder.
func settings() (*config.Settings, error) {
	folder := os.Getenv(configsVariable)
	if !filepath.IsAbs(folder) {
		return nil, fmt.Errorf("%s must hold the full path of the configs folder, the one of settings.yaml", configsVariable)
	}
	path := filepath.Join(folder, "settings.yaml")
	f, err := os.Open(path) //nolint:gosec // whoever runs the CLI names it
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // only read
	s, err := config.ParseSettings(f)
	if err != nil {
		return nil, fmt.Errorf("%s:\n%w", path, err)
	}
	if filepath.Clean(s.Folders.Configs) != filepath.Clean(folder) {
		return nil, fmt.Errorf("%s: folders.configs is %s, and not the folder that this file is in", path, s.Folders.Configs)
	}
	return s, nil
}

// state is the CLI's own folder. On Windows, the one that does not follow the account to other machines.
func state() (string, error) {
	folder := os.UserConfigDir
	if goruntime.GOOS == "windows" {
		folder = os.UserCacheDir
	}
	dir, err := folder()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "keyless-agent-vm"), nil
}

func manager() (*sandbox.Manager, error) {
	s, err := settings()
	if err != nil {
		return nil, err
	}
	dir, err := state()
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	g := &gate.Gate{Dir: filepath.Join(dir, shared), Command: func(vm string) *exec.Cmd {
		return &exec.Cmd{Path: self, Args: []string{self, serve, vm}, Dir: dir}
	}}
	r, err := sbx.New(filepath.Join(dir, shared), func(vm string) (sbx.Way, error) {
		w, err := g.Way(vm)
		return sbx.Way{Port: w.Port, Password: w.Password}, err
	})
	if err != nil {
		return nil, err
	}
	say := func(text string) { fmt.Fprintln(os.Stderr, text) }
	inside := &setup.Setup{
		VMs: r, Logins: g, Say: say, Quarantine: s.Folders.Quarantine, Handover: s.Folders.Handover,
		Authority: func(vm string) ([]byte, error) {
			w, err := g.Way(vm)
			return w.Cert, err
		},
	}
	if i, err := os.Stdin.Stat(); err == nil && i.Mode()&os.ModeCharDevice != 0 {
		inside.Typed = os.Stdin
	}
	m := &sandbox.Manager{
		Settings: s, Dir: filepath.Join(dir, "sandboxes"), Runtime: r, Proxy: g, Transcripts: []string{".claude/projects"},
		Prepare: inside.Prepare, Agents: inside.Agents, Accept: accept,
		Undo: map[string]func(context.Context, string) error{
			sandbox.ProxyKind:  g.Delete,
			sandbox.ClaudeKind: func(ctx context.Context, vm string) error { return g.Logout(ctx, vm, &http.Client{}) },
		},
		Warn: func(text string) { say("warning: " + text) },
	}
	m.Patience.Start, m.Patience.Check, m.Patience.Collect, m.Patience.Stop = 3*time.Minute, 3*time.Minute, 10*time.Minute, 3*time.Minute // a proxy may take 75 s to stop
	return m, nil
}

// accept refuses a config that the proxy or the setup cannot honor.
func accept(c *config.Sandbox) error {
	_, err := setup.Read(c)
	return errors.Join(gate.Check(c), err)
}

// serveProxy is the process of a sandbox's proxy. What it writes first says to the command that started it how it went.
func serveProxy(vm string, out io.Writer) error {
	err := func() error {
		s, err := settings()
		if err != nil {
			return err
		}
		dir, err := state()
		if err != nil {
			return err
		}
		f, err := os.Open(s.ValuesList)
		if err != nil {
			return err
		}
		list, err := values.Parse(f)
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		ctx, end := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer end()
		server := &gate.Server{Dir: filepath.Join(dir, shared), VM: vm, Values: list, Public: gate.Public}
		return server.Serve(ctx, func() error {
			_, err := fmt.Fprintln(out, gate.Ready)
			return errors.Join(err, os.Stdout.Close()) // so that the command goes on
		})
	}()
	if err != nil {
		_, _ = fmt.Fprintln(out, err)
	}
	return err
}

func list(ctx context.Context, m commands, out io.Writer) error {
	all, err := m.List(ctx)
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	if len(all) > 0 {
		_, _ = fmt.Fprintln(w, "NAME\tSTATE\tCREATED\tLEFT TO DELETE")
	}
	for _, s := range all {
		name, made, left := s.Name, "", make([]string, 0, len(s.Left))
		if name == "" {
			name = "(" + s.VM + ", unknown)"
		}
		if !s.Created.IsZero() {
			made = s.Created.Local().Format("2006-01-02 15:04")
		}
		for _, r := range s.Left {
			left = append(left, r.Kind)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, s.State, made, strings.Join(left, ", "))
	}
	return errors.Join(err, w.Flush())
}

func cp(way, name, path string) func(context.Context, commands, io.Writer) error {
	switch way {
	case "in":
		return func(ctx context.Context, m commands, out io.Writer) error {
			if err := m.CopyIn(ctx, name, path); err != nil {
				return err
			}
			_, err := fmt.Fprintf(out, "%s: ~/inbox/%s\n", name, path)
			return err
		}
	case "out":
		return func(ctx context.Context, m commands, out io.Writer) error {
			to, err := m.CopyOut(ctx, name, path)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(out, to)
			return err
		}
	}
	return nil
}
