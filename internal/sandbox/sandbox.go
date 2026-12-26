// Package sandbox is the lifecycle of a sandbox, whatever its runtime (docs/plan.md, "Lifecycle").
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/disk"
	"github.com/Leynere/keyless-agent-vm/internal/gate"
	"github.com/Leynere/keyless-agent-vm/internal/manifest"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
	"github.com/Leynere/keyless-agent-vm/internal/transfer"
)

// Manager runs the commands of the CLI.
type Manager struct {
	Settings *config.Settings
	Dir      string // of the manifests, which only the CLI's account reads
	Runtime  runtime.Runtime
	Proxy    Proxy
	// Prepare sets a VM up from its config, at each start, and starts no agent.
	Prepare func(ctx context.Context, vm string, c *config.Sandbox) error
	// Agents starts the agents of a VM that passed its self-test. A failure leaves the VM as it is: it is as closed as ever.
	Agents func(ctx context.Context, vm string, c *config.Sandbox) error
	// Accept refuses a config that the rest of the CLI cannot honor, before anything is made or started.
	Accept func(*config.Sandbox) error
	// Undo deletes a resource of the manifest, by its kind, all but the VM. One already deleted is no error.
	Undo map[string]func(ctx context.Context, id string) error
	// Transcripts are the agents' own records, collected by destroy: paths under the home folder of the VM's user.
	Transcripts []string
	// Patience is how long destroy waits for a VM to start, to answer, to hand over its transcripts and to stop: a hostile one
	// may never do it.
	Patience struct{ Start, Check, Collect, Stop time.Duration }
	Warn     func(string)
}

// Proxy gives each VM its only way out: *gate.Gate.
type Proxy interface {
	// Make makes what the proxy of a VM holds. ProxyKind is its entry in the manifest.
	Make(vm, name string) error
	// Start starts it, again if it runs, with a config that was checked, or with the last one when it is nil.
	Start(ctx context.Context, vm string, c *config.Sandbox) error
	// Stop stops it. One that does not run is no error.
	Stop(ctx context.Context, vm string) error
	// Up says why it lets nothing through, if it does not: gate.ErrStopped after a forbidden value.
	Up(ctx context.Context, vm string) error
	// Test checks that what send sends from the VM comes through it.
	Test(ctx context.Context, vm string, send func(url, header string) error) error
	Resume(ctx context.Context, vm string) error
	// Logs gives the files of its log.
	Logs(vm string) []string
}

// The kinds of what the core has made for a sandbox, in the manifest.
const (
	ProxyKind  = "proxy"        // what Proxy.Make made
	ClaudeKind = "claude-login" // one that Claude Code may have since a start, held by the proxy
)

// logins writes down the logins that the agents of a config can get, before they run.
func logins(f *manifest.Manifest, c *config.Sandbox) error {
	r := manifest.Resource{Kind: ClaudeKind, ID: f.VM()}
	if c.Agents.ClaudeCode == nil || slices.Contains(f.Resources, r) {
		return nil
	}
	return f.Add(r.Kind, r.ID)
}

// Create makes the sandbox of <name>.yaml. When it fails, what it made stays in the manifest, for destroy.
func (m *Manager) Create(ctx context.Context, name string) error {
	c, err := m.config(ctx, name)
	if err != nil {
		return err
	}
	return m.create(ctx, c)
}

func (m *Manager) create(ctx context.Context, c *config.Sandbox) error {
	f, err := manifest.New(m.Dir, c.Name)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := m.make(ctx, f, c); err != nil {
		return errors.Join(fmt.Errorf("the VM was not made: %w\nRun destroy %s to remove what is left", err, c.Name), m.abandon(ctx, f.VM()))
	}
	if err := m.audit(ctx, f.VM(), c); err != nil {
		return err
	}
	f.Ready, f.Checked = true, true
	if err := f.Save(); err != nil {
		return errors.Join(fmt.Errorf("the sandbox was not recorded, so the VM is stopped: %w\nRun destroy %s", err, c.Name), m.abandon(ctx, f.VM()))
	}
	return m.agents(ctx, f, c)
}

func (m *Manager) agents(ctx context.Context, f *manifest.Manifest, c *config.Sandbox) error {
	if c == nil || m.Agents == nil {
		return nil
	}
	if err := m.Proxy.Up(ctx, f.VM()); errors.Is(err, gate.ErrStopped) { // already said: they could reach nothing
		return nil
	}
	if err := m.Agents(ctx, f.VM(), c); err != nil {
		return fmt.Errorf("the sandbox runs, without its agents: %w\nRun start %s to try again", err, f.Name)
	}
	return nil
}

// make makes the proxy first: the VM needs its port and its password.
func (m *Manager) make(ctx context.Context, f *manifest.Manifest, c *config.Sandbox) error {
	if err := f.Add(ProxyKind, f.VM()); err != nil {
		return err
	}
	if err := m.Proxy.Make(f.VM(), c.Name); err != nil {
		return err
	}
	if err := logins(f, c); err != nil {
		return err
	}
	if err := m.Proxy.Start(ctx, f.VM(), c); err != nil {
		return err
	}
	return m.Runtime.Create(ctx, f.VM(), c)
}

// abandon stops a VM whose create did not go to its end: it may run, and nobody could use it.
func (m *Manager) abandon(ctx context.Context, vm string) error {
	ctx, end := context.WithTimeout(context.WithoutCancel(ctx), m.Patience.Stop)
	defer end()
	err := m.Runtime.Stop(ctx, vm)
	if err != nil {
		if states, unknown := m.Runtime.States(ctx); unknown == nil && (states[vm] == "" || states[vm] == runtime.Stopped) {
			err = nil // there was nothing to stop
		} else {
			err = fmt.Errorf("the VM may still run: %w", err)
		}
	}
	return errors.Join(err, m.Proxy.Stop(ctx, vm))
}

// audit sets a VM up, and stops one that is not as closed as it was made, or whose traffic does not come through its proxy.
// The config is nil when destroy starts it, only to look at what it holds.
func (m *Manager) audit(ctx context.Context, vm string, c *config.Sandbox) error {
	err := m.Runtime.Audit(ctx, vm)
	if err == nil && c != nil && m.Prepare != nil {
		if err = m.Prepare(ctx, vm, c); err != nil {
			if closed := m.Proxy.Up(ctx, vm); errors.Is(closed, gate.ErrStopped) { // what it downloads cannot come: start does it later
				err = fmt.Errorf("%w\nThe VM was not set up: %w", closed, err)
			}
		}
	}
	if err == nil {
		err = m.test(ctx, vm)
	}
	if errors.Is(err, gate.ErrStopped) { // nothing goes out at all, and its owner needs to look inside
		m.Warn(err.Error())
		err = nil
	}
	if err != nil {
		// Also when the audit failed because the command was interrupted.
		return errors.Join(fmt.Errorf("the self-test failed, so the VM is stopped: %w", err), m.halt(context.WithoutCancel(ctx), vm))
	}
	return nil
}

// test has the VM send a value to its proxy, with the settings that every program in it uses.
func (m *Manager) test(ctx context.Context, vm string) error {
	return m.Proxy.Test(ctx, vm, func(url, header string) error {
		return m.Runtime.Run(ctx, vm, nil, io.Discard, "sh", "-c", probe, "sh", url, header)
	})
}

// halt stops a VM, then its proxy, which logs what the VM does until its end.
func (m *Manager) halt(ctx context.Context, vm string) error {
	ctx, end := context.WithTimeout(ctx, m.Patience.Stop)
	defer end()
	return errors.Join(m.Runtime.Stop(ctx, vm), m.Proxy.Stop(ctx, vm))
}

// config reads a sandbox's config, from the configs folder only, and has the runtime agree to it.
func (m *Manager) config(ctx context.Context, name string) (*config.Sandbox, error) {
	if err := manifest.CheckName(name); err != nil {
		return nil, err
	}
	if err := m.Settings.OnDisk(); err != nil {
		return nil, err
	}
	if _, err := m.recipients(); err != nil { // now, rather than at destroy
		return nil, err
	}
	path := filepath.Join(m.Settings.Folders.Configs, name+".yaml")
	f, err := os.Open(path) //nolint:gosec // the name is checked
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // only read
	c, err := config.ParseSandbox(f, name)
	if err != nil {
		return nil, fmt.Errorf("%s:\n%w", path, err)
	}
	if m.Accept != nil {
		if err := m.Accept(c); err != nil {
			return nil, fmt.Errorf("%s:\n%w", path, err)
		}
	}
	return c, m.Runtime.Check(ctx, c)
}

// Start starts a stopped sandbox.
func (m *Manager) Start(ctx context.Context, name string) error {
	c, err := m.config(ctx, name)
	if err != nil {
		return err
	}
	f, err := m.open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if !slices.Contains(f.Resources, manifest.Resource{Kind: ProxyKind, ID: f.VM()}) {
		return fmt.Errorf("the destroy of %s went too far to take it back, its proxy is gone: run destroy %s again", name, name)
	}
	// It will hold new work: a destroy that was interrupted begins again.
	if err := errors.Join(clearMark(f, &f.Collected), clearMark(f, &f.Destroying)); err != nil {
		return err
	}
	return m.start(ctx, f, c)
}

// clearMark takes back a mark of the manifest, on the disk too, before anything relies on its absence.
func clearMark(f *manifest.Manifest, mark *bool) error {
	if !*mark {
		return nil
	}
	*mark = false
	return f.Save()
}

func (m *Manager) start(ctx context.Context, f *manifest.Manifest, c *config.Sandbox) error {
	if err := clearMark(f, &f.Checked); err != nil { // if this command dies here, the VM runs and nobody has checked it
		return err
	}
	if c != nil {
		if err := logins(f, c); err != nil {
			return err
		}
	}
	err := m.Proxy.Start(ctx, f.VM(), c)
	if err == nil {
		err = m.Runtime.Start(ctx, f.VM())
	}
	if err != nil {
		// It may run all the same, when the command was interrupted for instance, and nobody has checked it.
		return errors.Join(fmt.Errorf("the VM did not start as it should, so it is stopped: %w", err), m.halt(context.WithoutCancel(ctx), f.VM()))
	}
	if err := m.audit(ctx, f.VM(), c); err != nil {
		return err
	}
	f.Checked = true
	if err := f.Save(); err != nil {
		f.Checked = false
		return errors.Join(fmt.Errorf("the self-test was not recorded, so the VM is stopped: %w", err), m.halt(context.WithoutCancel(ctx), f.VM()))
	}
	return m.agents(ctx, f, c)
}

// Stop stops a sandbox, which keeps its disk.
func (m *Manager) Stop(ctx context.Context, name string) error {
	f, err := manifest.Open(m.Dir, name) // also one that create left half-way
	if err != nil {
		return err
	}
	defer f.Close()
	// Whatever starts it again, it is checked first, and destroy looks at it.
	f.Checked, f.Collected = false, false
	err = f.Save()
	if err != nil { // a full disk, for instance, is no reason to let it run
		err = fmt.Errorf("the stop was not recorded, so a destroy could miss new work: run stop %s again first: %w", name, err)
	}
	return errors.Join(err, m.Runtime.Stop(ctx, f.VM()), m.Proxy.Stop(ctx, f.VM()))
}

// open gives a sandbox whose create went to its end.
func (m *Manager) open(name string) (*manifest.Manifest, error) {
	f, err := manifest.Open(m.Dir, name)
	if err != nil {
		return nil, err
	}
	if !f.Ready {
		f.Close()
		return nil, fmt.Errorf("the sandbox %s was not made whole: destroy it, then create it again", name)
	}
	return f, nil
}

// usable gives a sandbox to work in.
func (m *Manager) usable(ctx context.Context, name string) (*manifest.Manifest, error) {
	f, err := m.open(name)
	if err != nil {
		return nil, err
	}
	switch {
	case f.Destroying:
		err = fmt.Errorf("the destroy of %s has begun, and would not see new work: run it again, or start the sandbox to keep it", name)
	case !f.Checked:
		err = fmt.Errorf("the sandbox %s has not passed its self-test: start it", name)
	default:
		err = m.recheck(ctx, f)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// recheck looks at the VM before each use: it may have been restarted without the CLI since its self-test.
func (m *Manager) recheck(ctx context.Context, f *manifest.Manifest) error {
	states, err := m.Runtime.States(ctx)
	if err != nil {
		return err
	}
	if states[f.VM()] != runtime.Running {
		return fmt.Errorf("the sandbox %s is not running: start it", f.Name)
	}
	// One closed by a forbidden value is still used, to see what happened. One that does not run is no danger: nothing goes out.
	if err := m.Proxy.Up(ctx, f.VM()); err != nil && !errors.Is(err, gate.ErrStopped) {
		return err
	}
	err = m.Runtime.Audit(ctx, f.VM())
	if err == nil || ctx.Err() != nil { // interrupted: the VM is not used, and the agents at work in it go on
		return err
	}
	return errors.Join(fmt.Errorf("the self-test failed, so the VM is stopped: %w", err),
		clearMark(f, &f.Checked), m.halt(context.WithoutCancel(ctx), f.VM()))
}

// Terminal opens a terminal in a sandbox, on a command or on its shell. It holds no lock: cp works meanwhile.
func (m *Manager) Terminal(ctx context.Context, name string, command ...string) error {
	f, err := m.usable(ctx, name)
	if err != nil {
		return err
	}
	f.Close()
	err = m.Runtime.Terminal(ctx, f.VM(), command...)
	var ended *exec.ExitError
	if errors.As(err, &ended) && ended.ExitCode() > 0 {
		return Exit(ended.ExitCode())
	}
	return err
}

// Exit is how the command of a terminal ended, which said why itself.
type Exit int

func (e Exit) Error() string { return fmt.Sprintf("the terminal ended with code %d", int(e)) }

// Resume lets the traffic of a sandbox through again, after a forbidden value stopped it.
func (m *Manager) Resume(ctx context.Context, name string) error {
	f, err := m.usable(ctx, name)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := m.Proxy.Resume(ctx, f.VM()); err != nil {
		return err
	}
	// It may have been stopped since before its start, which then could not test it.
	if err := m.test(ctx, f.VM()); err != nil && ctx.Err() == nil {
		return errors.Join(fmt.Errorf("the self-test failed, so the VM is stopped: %w", err), clearMark(f, &f.Checked), m.halt(context.WithoutCancel(ctx), f.VM()))
	}
	return ctx.Err()
}

// Destroy deletes a sandbox and all that was made for it. Without force, it refuses while there is unpushed work, or if
// the transcripts cannot be collected. It can be interrupted anywhere and run again.
func (m *Manager) Destroy(ctx context.Context, name string, force bool) error {
	f, err := manifest.Open(m.Dir, name)
	if err != nil {
		return err
	}
	defer f.Close()
	return m.destroy(ctx, f, force)
}

func (m *Manager) destroy(ctx context.Context, f *manifest.Manifest, force bool) error {
	if f.Ready { // also when it was collected: the VM may have run since
		left := true
		if err := m.leave(ctx, f, force); err != nil {
			if !force || ctx.Err() != nil { // ctx is the one of whoever runs the command, not of our own patience
				return fmt.Errorf("%w\nThe VM is kept. destroy --force goes on without", err)
			}
			// It may still run, and must not while its resources are deleted, nor after if its own deletion fails.
			m.Warn(errors.Join(err, m.halt(ctx, f.VM())).Error())
			if err := ctx.Err(); err != nil {
				return err
			}
			left = false
		}
		if !f.Collected { // otherwise, the destroy that collected it kept the log too
			if err := m.keepLog(f); err != nil {
				err = fmt.Errorf("the proxy's log was not collected: %w", err)
				if !force {
					return fmt.Errorf("%w\nThe VM is kept. destroy --force goes on without", err)
				}
				m.Warn(err.Error())
			}
		}
		if left {
			f.Collected = true // otherwise, if this destroy does not end, the next one looks at the VM
		}
		f.Destroying = true
		if err := f.Save(); err != nil {
			if !force {
				return err
			}
			m.Warn(err.Error())
		}
		if err := m.sweep(f); err != nil {
			m.Warn(err.Error())
		}
	} else if err := m.abandon(ctx, f.VM()); err != nil { // a create that was killed left it running, maybe
		if !force || ctx.Err() != nil {
			return err
		}
		m.Warn(err.Error())
	}
	for _, r := range slices.Backward(slices.Clone(f.Resources)) {
		undo := m.Undo[r.Kind]
		if r.Kind == manifest.VM {
			undo = m.Runtime.Delete
		}
		if undo == nil {
			return fmt.Errorf("this version cannot delete the %s %s: use the one that made it", r.Kind, r.ID)
		}
		if err := undo(ctx, r.ID); err != nil {
			if !force || r.Kind != ClaudeKind || ctx.Err() != nil {
				return fmt.Errorf("the %s %s is not deleted: %w\nRun destroy %s again", r.Kind, r.ID, err, f.Name)
			}
			// Nothing here can do more, and its owner can.
			m.Warn(fmt.Sprintf("the Claude login of %s may still work: sign it out on claude.ai, in the settings of the account (%v)", f.Name, err))
		}
		if err := f.Drop(r); err != nil {
			if !force || r.Kind == manifest.VM {
				return err
			}
			m.Warn(err.Error()) // on the disk, the manifest still lists it: if this destroy does not end, the next one deletes it twice
		}
	}
	return nil
}

// leave checks that no work is lost with the VM, collects the transcripts, and leaves the VM stopped. The agents write until
// they are stopped, so what counts is what is seen once the VM was stopped and started again without them. A first look, while
// they work, refuses without disturbing them. With force, one look is enough: what is written after it is lost.
//
// If destroy ends there, and somebody starts then stops the VM without the CLI, the next destroy does not see it. Nor does it
// see what a program that starts with the VM writes during the last look. A VM that was stopped is stopped again when it fails.
func (m *Manager) leave(ctx context.Context, f *manifest.Manifest, force bool) (err error) {
	states, err := m.Runtime.States(ctx)
	if err != nil {
		return err
	}
	first, working := "", states[f.VM()] == runtime.Running
	switch states[f.VM()] {
	case runtime.Running:
		if err := clearMark(f, &f.Collected); err != nil { // it ran since: what was looked at is no more what it holds
			return err
		}
		if first, err = m.look(ctx, f, force); err != nil {
			return err
		}
		if force {
			return m.halt(ctx, f.VM())
		}
		defer func() {
			if err != nil {
				err = fmt.Errorf("%w\nIts agents are stopped, or may be: start %s to keep it", err, f.Name)
			}
		}()
	case runtime.Stopped:
		if f.Collected {
			return nil
		}
	case "":
		if f.Collected {
			return nil
		}
		return errors.New("the VM is gone, and its transcripts with it")
	default: // it may have run since its last look
		return fmt.Errorf("the VM is %q, which this version of the CLI does not know: nobody can look at what it holds", states[f.VM()])
	}
	defer func() {
		if err != nil { // also when the command was interrupted
			err = errors.Join(err, clearMark(f, &f.Checked), m.halt(context.WithoutCancel(ctx), f.VM()))
		}
	}()
	if working {
		if err := m.halt(ctx, f.VM()); err != nil {
			return err
		}
	}
	if err := m.wake(ctx, f); err != nil {
		return err
	}
	if _, err := m.look(ctx, f, force); err != nil {
		return err
	}
	if err := os.RemoveAll(first); err != nil { // the last look collected the same, and what came after
		m.Warn(err.Error())
	}
	return m.halt(ctx, f.VM())
}

// look refuses a VM that holds unpushed work, unless forced, then collects its transcripts and gives their folder.
func (m *Manager) look(ctx context.Context, f *manifest.Manifest, force bool) (string, error) {
	if !force {
		if err := m.unpushed(ctx, f.VM()); err != nil {
			return "", err
		}
	}
	to, err := m.collect(ctx, f)
	if err != nil {
		return "", fmt.Errorf("the transcripts were not collected: %w", err)
	}
	return to, nil
}

func (m *Manager) wake(ctx context.Context, f *manifest.Manifest) error {
	ctx, end := context.WithTimeout(ctx, m.Patience.Start)
	defer end()
	return m.start(ctx, f, nil)
}

func (m *Manager) recipients() ([]age.Recipient, error) {
	to, err := age.ParsePostQuantumRecipients(strings.NewReader(m.Settings.AgeRecipient))
	if err != nil { // its own message can hold the key, which can be the wrong one
		return nil, errors.New("ageRecipient: not a public key made by age-keygen 1.4 or later")
	}
	return to, nil
}

func (m *Manager) collect(ctx context.Context, f *manifest.Manifest) (string, error) {
	if len(m.Transcripts) == 0 {
		return "", nil
	}
	to, err := m.recipients()
	if err != nil {
		return "", err
	}
	ctx, end := context.WithTimeout(ctx, m.Patience.Collect)
	defer end()
	seal := func(w io.Writer) (io.WriteCloser, error) { return age.Encrypt(w, to...) }
	return m.pull(ctx, f, "transcripts", seal, append([]string{"sh", "-c", transcripts, "sh"}, m.Transcripts...))
}

// keepLog encrypts the proxy's log into the quarantine, once the proxy is stopped.
func (m *Manager) keepLog(f *manifest.Manifest) error {
	logs := m.Proxy.Logs(f.VM())
	if len(logs) == 0 {
		return nil
	}
	to, err := m.recipients()
	if err != nil {
		return err
	}
	folder := m.folder(f, "proxy")
	if err := os.Mkdir(folder+".part", 0o750); err != nil {
		return err
	}
	for _, path := range logs {
		if err := seal(path, filepath.Join(folder+".part", filepath.Base(path)+".age"), to); err != nil {
			return errors.Join(err, os.RemoveAll(folder+".part"))
		}
	}
	return disk.Replace(folder+".part", folder)
}

func seal(from, to string, recipients []age.Recipient) error {
	in, err := os.Open(from) //nolint:gosec // a log of the CLI's own folder
	if err != nil {
		return err
	}
	defer in.Close()                                                      //nolint:errcheck // only read
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // in the quarantine
	if err != nil {
		return err
	}
	w, err := age.Encrypt(out, recipients...)
	if err == nil {
		_, err = io.Copy(w, in)
		err = errors.Join(err, w.Close(), out.Sync())
	}
	return errors.Join(err, out.Close())
}

// Rebuild deletes a sandbox and makes it again from its config, which is checked first.
func (m *Manager) Rebuild(ctx context.Context, name string, force bool) error {
	c, err := m.config(ctx, name)
	if err != nil {
		return err
	}
	if err := m.Destroy(ctx, name, force); err != nil {
		return err
	}
	return m.create(ctx, c)
}

// Status is a line of list.
type Status struct {
	Name    string // empty for a VM that no manifest knows
	VM      string
	State   string
	Created time.Time
	Left    []manifest.Resource // what an interrupted create or destroy left
}

// List gives the sandboxes and what is left of others. It says what it could not read, and still gives the rest.
func (m *Manager) List(ctx context.Context) ([]Status, error) {
	states, err := m.Runtime.States(ctx)
	if err != nil {
		states = nil
	}
	errs := []error{err}
	names, err := manifest.Names(m.Dir)
	errs = append(errs, err)
	var out []Status
	for _, name := range names {
		f, err := manifest.Look(m.Dir, name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s := Status{Name: name, VM: f.VM(), State: string(states[f.VM()]), Created: f.Created}
		switch {
		case states == nil:
			s.State = "unknown"
		case s.State == "":
			s.State = "no VM"
		}
		if !f.Ready || f.Destroying || s.State == "no VM" {
			s.Left = f.Resources
		}
		delete(states, f.VM())
		out = append(out, s)
	}
	for vm, state := range states {
		if strings.HasPrefix(vm, "kav-") {
			out = append(out, Status{VM: vm, State: string(state), Left: []manifest.Resource{{Kind: manifest.VM, ID: vm}}})
		}
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name+"\x00"+a.VM, b.Name+"\x00"+b.VM) })
	return out, errors.Join(errs...)
}

// limits caps what one copy out of a sandbox writes on my disk.
var limits = transfer.Limits{Bytes: 5 << 30, Entries: 100_000}
