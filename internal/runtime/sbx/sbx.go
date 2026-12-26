// Package sbx is the runtime adapter for Docker Sandboxes: it drives the sbx command (docs/adr/0001-runtime.md).
//
// sbx documents neither its JSON nor its error texts. What is read here was recorded from the pinned version, and a field
// that was not there then is refused: it can be a new way for a sandbox to reach my machine.
package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/disk"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
)

// Version is the only version of sbx that this adapter drives. Another one is recorded and tried first.
const Version = "v0.57.0"

const (
	// base is Docker's own template and kit in one: an agent's user with sudo, Docker, git and tmux.
	digest = "sha256:8c717c549fb6290283d8544d972d7ebe0b846293a44a9beb33028703a9bc8f0e"
	base   = "docker.io/sbx/shell@" + digest

	rootDisk = 20 // GB, which sbx does not let choose. Docker has a disk of its own beside it

	host = "host.docker.internal" // my machine's loopback, seen from a sandbox
)

// settings are those of sbx that open a way between the sandboxes and my machine, or that would change what this adapter
// asks for. Most have another value when sbx is installed.
var settings = map[string]any{
	"browser.enabled":                false, // meant to let a sandbox open a page in my machine's browser. None could when tried
	"claude.chrome":                  false, // and read its tabs
	"claude.remoteControl":           false, // sbx would hold Claude's login, which is the proxy's to hold
	"clipboard.imagePaste":           false,
	"clipboard.textCopy":             false,
	"clipboard.textPaste":            false,
	"kit.shortcuts.shell":            "",
	"mcp.forceLocalGateway":          false,
	"model.providers":                map[string]any{},
	"model.server.enabled":           false, // a server on my machine, which downloads what it runs
	"mounts.allowSensitiveState":     false,
	"no_proxy":                       "",
	"no_proxy.sandbox":               "",
	"platform.images.registryMirror": "",
	"platform.images.useDHI":         false,
	"proxy":                          "", // sbx's upstream proxy let traffic out directly (ADR 0001)
	"proxy.sandbox":                  "",
	"secret.allowPlaintextHTTP":      "none",
	"skills.defaultMode":             "off",
	"ssh.agentForwardingEnabled":     false,
	"ssh.autoCreate":                 false,
	"telemetry.disabled":             true,
}

// Way is a sandbox's own port of the proxy, on my machine's loopback, and the password it takes.
type Way struct {
	Port     int
	Password string
}

// Runtime is the adapter.
type Runtime struct {
	command string
	dir     string
	way     func(vm string) (Way, error)
}

var _ runtime.Runtime = (*Runtime)(nil)

// New finds sbx. dir is a folder that only this account reads: a VM's password is there while sbx makes the VM. The way of a
// VM must be the same for as long as the VM exists.
func New(dir string, way func(vm string) (Way, error)) (*Runtime, error) {
	command, err := exec.LookPath("sbx")
	if err != nil {
		return nil, fmt.Errorf("sbx (Docker Sandboxes) is not installed for this account: %w", err)
	}
	return &Runtime{command, dir, way}, nil
}

// Check refuses another version of sbx, settings that open my machine, and a size that sbx cannot give.
func (r *Runtime) Check(ctx context.Context, c *config.Sandbox) error {
	if c.Resources.CPUs > goruntime.NumCPU() {
		return fmt.Errorf("resources.cpus: this machine has %d", goruntime.NumCPU())
	}
	have, err := memory()
	if err != nil {
		return err
	}
	if n, err := strconv.ParseUint(strings.TrimSuffix(c.Resources.Memory, "G"), 10, 32); err != nil || n > have>>30 {
		return fmt.Errorf("resources.memory: this machine has %dG", have>>30)
	}
	if _, err := dockerDisk(c); err != nil {
		return err
	}
	return r.host(ctx)
}

// dockerDisk is what is left of the disk for Docker, in GB.
func dockerDisk(c *config.Sandbox) (int, error) {
	n, err := strconv.Atoi(strings.TrimSuffix(c.Resources.Disk, "G"))
	if err != nil || n <= rootDisk {
		return 0, fmt.Errorf("resources.disk: Docker Sandboxes gives %dG to the system, and what is above it to Docker: ask for %dG or more", rootDisk, rootDisk+1)
	}
	return n - rootDisk, nil
}

// host checks sbx itself, and that it opens nothing to all the VMs.
func (r *Runtime) host(ctx context.Context) error {
	return together(
		func() error {
			var v struct {
				Client, Server struct{ Version, State string }
			}
			if err := r.read(ctx, &v, false, "version", "--json"); err != nil {
				return err
			}
			if v.Client.Version != Version || v.Server.Version != Version {
				return fmt.Errorf("sbx is %q and its daemon %q: this version of the CLI needs %s for both", v.Client.Version, v.Server.Version, Version)
			}
			return nil
		},
		func() error {
			var list []struct {
				Key   string
				Value any
			}
			if err := r.read(ctx, &list, false, "settings", "ls", "--json"); err != nil {
				return err
			}
			got := map[string]any{}
			for _, s := range list {
				got[s.Key] = s.Value
			}
			var errs []error
			for key, want := range settings {
				if v, ok := got[key]; !ok || !reflect.DeepEqual(v, want) {
					value, _ := json.Marshal(want) // made of the values above
					errs = append(errs, fmt.Errorf("sbx's setting %s must be %s", key, value))
				}
			}
			if errs == nil {
				return nil
			}
			slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
			return fmt.Errorf("%w\nSet each with sbx settings set, then run sbx daemon restart: without it, some keep their old value, and sbx does not say so here", errors.Join(errs...))
		},
		func() error { return r.closed(ctx, "", "") },
	)
}

// Create makes a VM with no folder, skill, MCP server or key of my machine, then opens its port of the proxy. Until then,
// it reaches nothing.
func (r *Runtime) Create(ctx context.Context, vm string, c *config.Sandbox) error {
	if err := r.create(ctx, vm, c); err != nil {
		return err
	}
	if err := r.Start(ctx, vm); err != nil { // it runs already, but only until its last session ends
		return err
	}
	seen, err := r.inspect(ctx, vm)
	if err != nil {
		return err
	}
	return seen.whole()
}

// create is Create without its checks.
func (r *Runtime) create(ctx context.Context, vm string, c *config.Sandbox) error {
	docker, err := dockerDisk(c)
	if err != nil {
		return err
	}
	way, err := r.way(vm)
	if err != nil {
		return err
	}
	env, err := r.environment(vm, way)
	if err != nil {
		return err
	}
	args := []string{
		"--no-input", "create", "--name", vm, "--no-progress", "--skills", "off", "--static-mcp", "none",
		"--cpus", strconv.Itoa(c.Resources.CPUs), "--memory", strings.ToLower(c.Resources.Memory), "--env-file", env, base,
	}
	_, err = r.call(ctx, []string{"DOCKER_SANDBOXES_DOCKER_SIZE=" + strconv.Itoa(docker) + "g"}, args...)
	if err := errors.Join(err, r.forget(vm)); err != nil {
		return err
	}
	_, err = r.call(ctx, nil, "policy", "allow", "network", "--sandbox", vm, address(way))
	return err
}

func address(w Way) string { return "localhost:" + strconv.Itoa(w.Port) }

func (r *Runtime) secret(vm string) string { return filepath.Join(r.dir, vm+".env") }

// forget deletes the file of environment. Delete does it too: a create that was killed leaves it.
func (r *Runtime) forget(vm string) error {
	if err := disk.Retry(func() error { return os.Remove(r.secret(vm)) }); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// environment writes the variables of the VM to a file: a command line can be read by the other programs of my machine.
func (r *Runtime) environment(vm string, w Way) (string, error) {
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(r.secret(vm), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	url := fmt.Sprintf("http://kav:%s@%s:%d", w.Password, host, w.Port)
	_, err = fmt.Fprintf(f, "HTTP_PROXY=%[1]s\nHTTPS_PROXY=%[1]s\nhttp_proxy=%[1]s\nhttps_proxy=%[1]s\n", url)
	if err := errors.Join(err, f.Close()); err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), nil
}

// Start starts a VM, and keeps it running with nobody in it. What starts with the VM is hostile and runs before Audit can look
// at it: sbx itself, the VM's rules and what it holds of my machine are checked first.
func (r *Runtime) Start(ctx context.Context, vm string) error {
	way, err := r.way(vm)
	if err != nil {
		return err
	}
	if err := together(
		func() error { return r.host(ctx) },
		func() error { return r.closed(ctx, vm, address(way)) },
		func() error {
			i, err := r.inspect(ctx, vm)
			if err != nil {
				return err
			}
			return i.alone()
		},
	); err != nil {
		return err
	}
	return r.start(ctx, vm)
}

// start is Start without its checks.
func (r *Runtime) start(ctx context.Context, vm string) error {
	_, err := r.call(ctx, nil, "--no-input", "run", "-d", "--name", vm)
	return err
}

// Stop stops a VM. One that is stopped already is no error.
func (r *Runtime) Stop(ctx context.Context, vm string) error {
	_, err := r.call(ctx, nil, "stop", vm)
	return err
}

// Delete deletes a VM, and its rule with it.
func (r *Runtime) Delete(ctx context.Context, vm string) error {
	_, err := r.call(ctx, nil, "rm", "--force", vm)
	left := r.forget(vm)
	if err == nil {
		return left
	}
	// sbx has the same exit code for a VM that does not exist as for any failure.
	states, unknown := r.States(ctx)
	if _, there := states[vm]; unknown == nil && !there {
		return left
	}
	return errors.Join(err, unknown, left)
}

// States lists the VMs.
func (r *Runtime) States(ctx context.Context) (map[string]runtime.State, error) {
	var list []struct{ Name, Status string }
	if err := r.read(ctx, &list, false, "ls", "--json"); err != nil {
		return nil, err
	}
	out := map[string]runtime.State{}
	for _, s := range list {
		if s.Name == "" || s.Status == "" {
			return nil, errors.New("sbx lists a VM without its name or its state")
		}
		out[s.Name] = runtime.State(s.Status)
	}
	return out, nil
}

// inspected is all that sbx inspect says of a VM. One more field makes the reading fail, and so does one that Audit judges
// and that is not there.
type inspected struct {
	ID             string   `json:"id"`
	CreatedAt      string   `json:"created_at"`
	Name           string   `json:"name"`
	Agent          string   `json:"agent"`
	Kits           []string `json:"kits"`
	State          string   `json:"state"`
	CreatedVersion string   `json:"created_version"`
	Uptime         string   `json:"uptime"`
	Image          string   `json:"image"`
	ImageDigest    string   `json:"image_digest"`
	CPUs           int      `json:"cpus"`
	Memory         string   `json:"memory"`
	Network        string   `json:"network"`
	NetworkPolicy  struct {
		Scope string `json:"scope"`
	} `json:"network_policy"`
	Proxy         string            `json:"proxy"`
	Detached      bool              `json:"detached"`
	MCPGateway    bool              `json:"mcp_gateway"`
	MCPMode       string            `json:"mcp_mode"`
	MCPServers    []json.RawMessage `json:"mcp_servers"`
	RuntimeMounts []json.RawMessage `json:"runtime_mounts"`
	Sessions      int               `json:"sessions"`
	DaemonVersion string            `json:"daemon_version"`
	DaemonUptime  string            `json:"daemon_uptime"`
	HostMounts    []json.RawMessage `json:"host_mounts"`
	WorkingDir    *string           `json:"working_dir"` // the folder of my machine it was made for
	EffectiveDir  string            `json:"effective_working_dir"`
}

func (r *Runtime) inspect(ctx context.Context, vm string) (*inspected, error) {
	i := &inspected{}
	if err := r.read(ctx, i, true, "inspect", vm, "--json"); err != nil {
		return nil, err
	}
	if i.Name != vm {
		return nil, fmt.Errorf("sbx answers for %q instead of %s", i.Name, vm)
	}
	return i, nil
}

// whole is alone, for a VM that runs: sbx must say all that alone looks at.
func (i *inspected) whole() error {
	switch {
	case i.HostMounts == nil || i.RuntimeMounts == nil || i.MCPServers == nil || i.MCPMode == "" || i.WorkingDir == nil:
		return errors.New("sbx does not say which folders or MCP servers the VM has")
	case i.Kits == nil || i.ImageDigest == "":
		return errors.New("sbx does not say what the VM is made from")
	}
	return i.alone()
}

// alone refuses a folder or an MCP server of my machine in the VM, the network of another one, and anything but the pinned base: sbx kit add makes the VM
// again with one more kit, which brings files, variables and commands. What sbx does not say is left to whole: nobody
// recorded what it leaves out for a stopped VM.
func (i *inspected) alone() error {
	switch {
	case len(i.HostMounts)+len(i.RuntimeMounts) > 0 || i.WorkingDir != nil && *i.WorkingDir != "":
		return errors.New("the VM holds a folder of my machine")
	case i.MCPMode != "" && i.MCPMode != "static" || len(i.MCPServers) > 0:
		return errors.New("the VM can use MCP servers of my machine")
	case i.Network != "" && i.Network != i.Name: // the scope of its rules is left to Audit: nobody recorded it for a stopped VM
		return errors.New("the VM is on the network of another one")
	case i.ImageDigest != "" && i.ImageDigest != digest || i.Kits != nil && !slices.Equal(i.Kits, []string{base}):
		return fmt.Errorf("the VM is made from %q and the kits %q, not from %s alone", i.ImageDigest, i.Kits, base)
	}
	return nil
}

// rule is all that sbx says of a rule.
type rule struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	PolicyID     string          `json:"policy_id"`
	PolicyName   string          `json:"policy_name"`
	Scope        string          `json:"scope"`
	AppliesTo    string          `json:"applies_to"`
	ResourceType string          `json:"resource_type"`
	Decision     string          `json:"decision"`
	Resources    []string        `json:"resources"`
	Origin       string          `json:"origin"`
	Layer        string          `json:"layer"`
	Status       string          `json:"status"`
	Reason       string          `json:"reason"`
	Editable     bool            `json:"editable"`
	SandboxID    string          `json:"sandbox_id"`
	Provenance   json.RawMessage `json:"provenance"`
	Actions      []string        `json:"actions"`
}

// Audit reads what sbx says of itself, of the VM and of its rules.
func (r *Runtime) Audit(ctx context.Context, vm string) error {
	way, err := r.way(vm)
	if err != nil {
		return err
	}
	return together(
		func() error { return r.host(ctx) },
		func() error {
			i, err := r.inspect(ctx, vm)
			if err != nil {
				return err
			}
			if err := i.whole(); err != nil {
				return err
			}
			if i.Network != vm || i.NetworkPolicy.Scope != "sandbox" {
				return errors.New("the VM does not have a network and rules of its own")
			}
			return nil
		},
		func() error {
			rules, err := r.rules(ctx, "policy", "ls", vm, "--json")
			if err != nil {
				return err
			}
			return onlyWay(rules, vm, address(way))
		},
	)
}

func (r *Runtime) rules(ctx context.Context, args ...string) ([]rule, error) {
	var p struct {
		Rules []rule `json:"rules"`
	}
	err := r.read(ctx, &p, true, args...)
	return p.Rules, err
}

// closed checks the rules that hold for a VM, which may be stopped, or those for all of them when no VM is named.
func (r *Runtime) closed(ctx context.Context, vm, address string) error {
	rules, err := r.rules(ctx, "policy", "ls", "--json")
	if err != nil {
		return err
	}
	return onlyWay(slices.DeleteFunc(rules, func(r rule) bool {
		return strings.HasPrefix(r.Scope, "sandbox:") && r.AppliesTo == r.Scope && r.Scope != "sandbox:"+vm
	}), vm, address)
}

// onlyWay refuses rules that let a VM reach anything but its port of the proxy, or not even that. With no VM, it refuses
// any that opens something.
func onlyWay(rules []rule, vm, address string) error {
	var way, closed bool
	for _, r := range rules {
		switch {
		case address != "" && r.Decision == "deny" && r.ID != "default-deny-all" && r.ResourceType == "network" && r.Status == "active" &&
			slices.ContainsFunc(r.Resources, func(on string) bool { return on == address || on == "localhost" || on == "**" }):
			return fmt.Errorf("a rule of sbx closes the VM's port of the proxy: %s", r.ID)
		case r.Decision == "deny":
			closed = closed || r.ID == "default-deny-all" && r.ResourceType == "network" && r.Scope == "global" && r.AppliesTo == "all" &&
				r.Status == "active" && slices.Equal(r.Resources, []string{"**"})
		// What a VM may mount if it is asked at its creation: Audit sees that nothing is.
		case r.ID == "default-fs-read-allow-all" && r.ResourceType == "filesystem:read",
			r.ID == "default-fs-write-allow-all" && r.ResourceType == "filesystem:write":
		case vm != "" && r.Decision == "allow" && r.ResourceType == "network" && r.Status == "active" && r.Scope == "sandbox:"+vm && r.AppliesTo == r.Scope &&
			slices.Equal(r.Resources, []string{address}) && slices.Equal(r.Actions, []string{"net:connect:tcp"}):
			way = true
		default:
			return fmt.Errorf("a rule of sbx opens more than the proxy: %q on %q (%s)", r.ResourceType, r.Resources, r.ID)
		}
	}
	switch {
	case !closed:
		return errors.New("sbx does not refuse the network by default: sbx policy ls must show default-deny-all")
	case vm != "" && !way:
		return fmt.Errorf("the VM cannot reach its port of the proxy: sbx has no rule for %s", address)
	}
	return nil
}

// Run runs a command in a VM. sbx starts a stopped VM for it: the core checks first that the VM runs.
func (r *Runtime) Run(ctx context.Context, vm string, in io.Reader, out io.Writer, command ...string) error {
	if len(command) == 0 {
		return errors.New("no command to run")
	}
	args := []string{"exec"}
	if in != nil {
		args = append(args, "-i")
	}
	var said tail
	c := r.prepare(ctx, nil, append(append(args, vm, "--"), command...)...)
	c.Stdin, c.Stdout, c.Stderr = in, out, &said
	return explain(ctx, command[0]+" in the VM", c.Run(), &said)
}

// Terminal gives the terminal of whoever runs the CLI to a command, or to a shell.
func (r *Runtime) Terminal(ctx context.Context, vm string, command ...string) error {
	return r.terminal(ctx, vm, command).Run()
}

func (r *Runtime) terminal(ctx context.Context, vm string, command []string) *exec.Cmd {
	if len(command) == 0 {
		command = []string{"bash", "-l"}
	}
	c := r.prepare(ctx, nil, append([]string{"exec", "-i", "-t", "-w", "/home/agent", vm, "--"}, command...)...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.SysProcAttr = nil // it has my terminal, and its Ctrl+C
	return c
}

// prepare gives sbx nothing of my environment that changes what it does.
func (r *Runtime) prepare(ctx context.Context, env []string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, r.command, args...) //nolint:gosec // sbx, found on the PATH; the names come from the manifest
	for _, v := range os.Environ() {
		name, _, _ := strings.Cut(strings.ToUpper(v), "=")
		if strings.HasPrefix(name, "DOCKER_") || strings.HasPrefix(name, "SBX_") || strings.HasSuffix(name, "_PROXY") || name == "SSH_AUTH_SOCK" {
			continue
		}
		c.Env = append(c.Env, v)
	}
	c.Env = append(c.Env, env...)
	c.SysProcAttr = apart()
	c.WaitDelay = 5 * time.Second // a program that sbx started can keep its output open
	return c
}

// call runs a command of sbx and gives what it writes.
func (r *Runtime) call(ctx context.Context, env []string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	var said tail
	c := r.prepare(ctx, env, args...)
	c.Stdout, c.Stderr = &out, &said
	what := args[0]
	if what == "--no-input" {
		what = args[1]
	}
	err := c.Run()
	return out.Bytes(), explain(ctx, "sbx "+what, err, &said)
}

// read runs a command of sbx that answers in JSON. With strict, a field that is not known is refused.
func (r *Runtime) read(ctx context.Context, to any, strict bool, args ...string) error {
	b, err := r.call(ctx, nil, args...)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if strict {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(to); err != nil {
		return fmt.Errorf("sbx %s answers what this version of the CLI does not know: %w", args[0], err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("sbx %s answers more than one thing", args[0])
	}
	return nil
}

// explain adds the end of what a command said to its error. It can come from the VM, so nothing in it reaches a terminal
// as more than text.
func explain(ctx context.Context, what string, err error, said *tail) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", what, ctx.Err())
	}
	text := strings.Map(func(c rune) rune {
		if unicode.IsPrint(c) && c != unicode.ReplacementChar {
			return c
		}
		return ' '
	}, string(said.kept))
	if text = strings.TrimSpace(text); text == "" {
		return fmt.Errorf("%s: %w", what, err)
	}
	return fmt.Errorf("%s: %w: %s", what, err, text)
}

// tail keeps the end of what is written to it.
type tail struct{ kept []byte }

func (t *tail) Write(b []byte) (int, error) {
	t.kept = append(t.kept, b[max(0, len(b)-1024):]...)
	t.kept = t.kept[max(0, len(t.kept)-1024):]
	return len(b), nil
}

// together runs checks at the same time, since each call of sbx takes a while, and gives all their errors.
func together(checks ...func() error) error {
	errs := make([]error, len(checks))
	var w sync.WaitGroup
	for i, check := range checks {
		w.Go(func() { errs[i] = check() })
	}
	w.Wait()
	return errors.Join(errs...)
}
