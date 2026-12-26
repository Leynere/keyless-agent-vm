// Package sandbox is the lifecycle of a sandbox, whatever its runtime (docs/plan.md, "Lifecycle").
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/manifest"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
	"github.com/Leynere/keyless-agent-vm/internal/transfer"
)

// Manager runs the commands of the CLI.
type Manager struct {
	Settings *config.Settings
	Dir      string // of the manifests, which only the CLI's account reads
	Runtime  runtime.Runtime
	// Undo deletes a resource of the manifest, by its kind, all but the VM. One already deleted is no error.
	Undo map[string]func(ctx context.Context, id string) error
	// Transcripts are the agents' own records, collected by destroy: paths under the home folder of the VM's user.
	Transcripts []string
	// Patience is how long destroy waits for a VM to start, to answer, to hand over its transcripts and to stop: a hostile one
	// may never do it.
	Patience struct{ Start, Check, Collect, Stop time.Duration }
	Warn     func(string)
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
	if err := m.Runtime.Create(ctx, f.VM(), c); err != nil {
		return errors.Join(fmt.Errorf("the VM was not made: %w\nRun destroy %s to remove what is left", err, c.Name), m.abandon(ctx, f.VM()))
	}
	if err := m.audit(ctx, f.VM()); err != nil {
		return err
	}
	f.Ready, f.Checked = true, true
	if err := f.Save(); err != nil {
		return errors.Join(fmt.Errorf("the sandbox was not recorded, so the VM is stopped: %w\nRun destroy %s", err, c.Name), m.abandon(ctx, f.VM()))
	}
	return nil
}

// abandon stops a VM whose create did not go to its end: it may run, and nobody could use it.
func (m *Manager) abandon(ctx context.Context, vm string) error {
	ctx, end := context.WithTimeout(context.WithoutCancel(ctx), m.Patience.Stop)
	defer end()
	err := m.Runtime.Stop(ctx, vm)
	if err == nil {
		return nil
	}
	if states, unknown := m.Runtime.States(ctx); unknown == nil && (states[vm] == "" || states[vm] == runtime.Stopped) {
		return nil // there was nothing to stop
	}
	return fmt.Errorf("the VM may still run: %w", err)
}

// audit stops a VM that is not as closed as it was made.
func (m *Manager) audit(ctx context.Context, vm string) error {
	if err := m.Runtime.Audit(ctx, vm); err != nil {
		// Also when the audit failed because the command was interrupted.
		return errors.Join(fmt.Errorf("the self-test failed, so the VM is stopped: %w", err), m.halt(context.WithoutCancel(ctx), vm))
	}
	return nil
}

func (m *Manager) halt(ctx context.Context, vm string) error {
	ctx, end := context.WithTimeout(ctx, m.Patience.Stop)
	defer end()
	return m.Runtime.Stop(ctx, vm)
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
	return c, m.Runtime.Check(ctx, c)
}

// Start starts a stopped sandbox.
func (m *Manager) Start(ctx context.Context, name string) error {
	if _, err := m.config(ctx, name); err != nil {
		return err
	}
	f, err := m.open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	// It will hold new work: a destroy that was interrupted begins again.
	if err := errors.Join(clearMark(f, &f.Collected), clearMark(f, &f.Destroying)); err != nil {
		return err
	}
	return m.start(ctx, f)
}

// clearMark takes back a mark of the manifest, on the disk too, before anything relies on its absence.
func clearMark(f *manifest.Manifest, mark *bool) error {
	if !*mark {
		return nil
	}
	*mark = false
	return f.Save()
}

func (m *Manager) start(ctx context.Context, f *manifest.Manifest) error {
	if err := clearMark(f, &f.Checked); err != nil { // if this command dies here, the VM runs and nobody has checked it
		return err
	}
	if err := m.Runtime.Start(ctx, f.VM()); err != nil {
		// It may run all the same, when the command was interrupted for instance, and nobody has checked it.
		return errors.Join(fmt.Errorf("the VM did not start as it should, so it is stopped: %w", err), m.halt(context.WithoutCancel(ctx), f.VM()))
	}
	if err := m.audit(ctx, f.VM()); err != nil {
		return err
	}
	f.Checked = true
	if err := f.Save(); err != nil {
		f.Checked = false
		return errors.Join(fmt.Errorf("the self-test was not recorded, so the VM is stopped: %w", err), m.halt(context.WithoutCancel(ctx), f.VM()))
	}
	return nil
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
	return errors.Join(err, m.Runtime.Stop(ctx, f.VM()))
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
	return m.Runtime.Terminal(ctx, f.VM(), command...)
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
		if err := m.leave(ctx, f, force); err != nil {
			if !force || ctx.Err() != nil { // ctx is the one of whoever runs the command, not of our own patience
				return fmt.Errorf("%w\nThe VM is kept. destroy --force goes on without", err)
			}
			// It may still run, and must not while its resources are deleted, nor after if its own deletion fails.
			m.Warn(errors.Join(err, m.halt(ctx, f.VM())).Error())
			if err := ctx.Err(); err != nil {
				return err
			}
		} else {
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
			return fmt.Errorf("the %s %s is not deleted: %w\nRun destroy %s again", r.Kind, r.ID, err, f.Name)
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
	return m.start(ctx, f)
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
