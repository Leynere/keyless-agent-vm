// Command keyless-agent-vm runs VMs where AI coding agents have full control while holding no key. For now it only
// checks its config files; the lifecycle comes with M2.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/Leynere/keyless-agent-vm/internal/config"
)

const usage = `usage:
  keyless-agent-vm check <file>...   check sandbox configs (<name>.yaml) and the CLI's settings (settings.yaml)
  keyless-agent-vm version`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "keyless-agent-vm:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		_, err := fmt.Fprintln(out, version())
		return err
	case len(args) > 1 && args[0] == "check":
		var errs []error
		for _, path := range args[1:] {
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
	return errors.New(usage)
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
