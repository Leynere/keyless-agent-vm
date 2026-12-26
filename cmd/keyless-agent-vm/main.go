// Command keyless-agent-vm runs VMs where AI coding agents have full control while holding no key.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"

	"github.com/Leynere/keyless-agent-vm/internal/agent"
	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/sandbox"
)

const usage = `usage:
  keyless-agent-vm create <name>             make the sandbox of <name>.yaml
  keyless-agent-vm list                      the sandboxes, and what is left of others
  keyless-agent-vm shell <name>              a terminal in a sandbox
  keyless-agent-vm attach <name>             its agents' terminal (Ctrl-b, then d, to leave them at work)
  keyless-agent-vm cp in <name> <file>       a file of the inbox folder, into ~/inbox of the sandbox
  keyless-agent-vm cp out <name> <path>      a file or a folder of the sandbox, into the quarantine folder
  keyless-agent-vm stop <name>               its disk is kept
  keyless-agent-vm start <name>              with its config as it is now, but its resources: rebuild changes those
  keyless-agent-vm resume <name>             open its network again, after a forbidden value closed it
  keyless-agent-vm rebuild [--force] <name>  destroy, then create
  keyless-agent-vm destroy [--force] <name>  --force: even with unpushed work, or without its transcripts
  keyless-agent-vm check <file>...           check sandbox configs (<name>.yaml) and the CLI's settings (settings.yaml)
  keyless-agent-vm version

The configs folder, with settings.yaml in it, is named by the variable KEYLESS_AGENT_VM_CONFIGS`

func main() {
	err := run(os.Args[1:], os.Stdout)
	var ended sandbox.Exit
	if len(os.Args) > 1 && os.Args[1] == "shell" && errors.As(err, &ended) { // of the last command typed there
		os.Exit(int(ended))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyless-agent-vm:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch command, rest := args[0], args[1:]; {
	case command == "version" && len(rest) == 0:
		_, err := fmt.Fprintln(out, version())
		return err
	case command == "check" && len(rest) > 0:
		return checkAll(rest, out)
	case command == serve && len(rest) == 1: // started by this program itself
		return serveProxy(rest[0], out)
	default:
		do := parse(command, rest)
		if do == nil {
			return errors.New(usage)
		}
		m, err := manager()
		if err != nil {
			return err
		}
		ctx := context.Background()
		if command == "shell" || command == "attach" { // Ctrl-C is for the command that runs there
			signal.Notify(make(chan os.Signal, 1), os.Interrupt) // caught and dropped: one that is ignored is ignored by sbx too
		} else {
			var end context.CancelFunc
			ctx, end = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			defer end()
		}
		return do(ctx, m, out)
	}
}

// parse gives what a command does, or nil when it is not written as usage says.
func parse(command string, args []string) func(context.Context, commands, io.Writer) error {
	force := false
	if command == "destroy" || command == "rebuild" {
		n := len(args)
		args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return a == "--force" })
		force = len(args) < n
	}
	if command != "cp" && slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") }) {
		return nil
	}
	if command == "list" && len(args) == 0 {
		return list
	}
	if command == "cp" && len(args) == 3 {
		return cp(args[0], args[1], args[2])
	}
	if len(args) != 1 {
		return nil
	}
	name := args[0]
	does := func(f func(context.Context, commands) error, said string) func(context.Context, commands, io.Writer) error {
		return func(ctx context.Context, m commands, out io.Writer) error {
			if err := f(ctx, m); err != nil || said == "" {
				return err
			}
			_, err := fmt.Fprintln(out, name+": "+said)
			return err
		}
	}
	switch command {
	case "create":
		return does(func(ctx context.Context, m commands) error { return m.Create(ctx, name) }, "created")
	case "start":
		return does(func(ctx context.Context, m commands) error { return m.Start(ctx, name) }, "started")
	case "stop":
		return does(func(ctx context.Context, m commands) error { return m.Stop(ctx, name) }, "stopped")
	case "resume":
		return does(func(ctx context.Context, m commands) error { return m.Resume(ctx, name) }, "its network is open again. If its agents do not run, start "+name+" starts them")
	case "shell":
		return does(func(ctx context.Context, m commands) error { return m.Terminal(ctx, name) }, "")
	case "attach":
		return does(func(ctx context.Context, m commands) error { return m.Terminal(ctx, name, agent.Attach()...) }, "")
	case "destroy":
		return does(func(ctx context.Context, m commands) error { return m.Destroy(ctx, name, force) }, "destroyed")
	case "rebuild":
		return does(func(ctx context.Context, m commands) error { return m.Rebuild(ctx, name, force) }, "made again")
	}
	return nil
}

func checkAll(paths []string, out io.Writer) error {
	var errs []error
	for _, path := range paths {
		if err := check(path); err != nil {
			errs = append(errs, fmt.Errorf("%s:\n%w", path, err))
			continue
		}
		if _, err := fmt.Fprintf(out, "%s: ok\n", path); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

func check(path string) error {
	f, err := os.Open(path) //nolint:gosec // the file to check is the argument
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // only read
	if filepath.Base(path) == "settings.yaml" {
		_, err = config.ParseSettings(f)
	} else {
		_, err = config.ParseSandbox(f, strings.TrimSuffix(filepath.Base(path), ".yaml"))
	}
	return err
}

// version is the tag a release was built from, which Go writes in the binary.
func version() string {
	if i, ok := debug.ReadBuildInfo(); ok && i.Main.Version != "" {
		return i.Main.Version
	}
	return "unknown"
}
