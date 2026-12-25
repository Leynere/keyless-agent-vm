// Package manifest keeps one file per sandbox that lists all that was made for it outside its VM, the VM first. Each thing
// is written before it is made and dropped after it is deleted, so that a crash leaves nothing unknown: destroy goes on
// from what the file says (docs/plan.md, "Lifecycle").
package manifest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/disk"
)

// VM is the kind of the first resource, and the last one deleted.
const VM = "vm"

// Resource is something made for a sandbox. ID is what its service, or my machine, needs to delete it: never a secret.
type Resource struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Manifest is held by one command at a time, until Close.
type Manifest struct {
	Name    string    `json:"name"`
	ID      string    `json:"id"` // new at each create
	Created time.Time `json:"created"`
	// Ready says that create went to its end. Before that, nobody worked in the sandbox.
	Ready bool `json:"ready"`
	// Checked says that the VM passed the self-test since the CLI last started it.
	Checked bool `json:"checked"`
	// Destroying says that destroy has begun to delete, whether it could collect or was forced to go on without.
	Destroying bool `json:"destroying"`
	// Collected says that destroy has taken what it keeps of the sandbox, and only has to delete.
	Collected bool       `json:"collected"`
	Resources []Resource `json:"resources"`

	path   string
	unlock func()
}

// ErrNone says that there is no such sandbox.
var ErrNone = errors.New("no such sandbox")

// The name of a sandbox comes from a command line and makes a path. The rule is the schema's: the reserved names are
// devices of Windows, and the CLI's own settings.yaml.
var (
	name     = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	reserved = regexp.MustCompile(`^(settings|con|prn|aux|nul|com[0-9]|lpt[0-9])$`)
)

// CheckName refuses a name that cannot be a sandbox's.
func CheckName(n string) error {
	if len(n) > 32 || !name.MatchString(n) || reserved.MatchString(n) {
		return fmt.Errorf("%q cannot be the name of a sandbox: lower-case letters, digits and hyphens, a letter first, 32 at most, and no name that Windows or settings.yaml uses", n)
	}
	return nil
}

// New writes the manifest of a new sandbox, with its VM as the first resource.
func New(dir, name string) (*Manifest, error) {
	m, err := held(dir, name)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(m.path); !errors.Is(err, fs.ErrNotExist) {
		m.Close()
		return nil, fmt.Errorf("the sandbox %s exists already, or a part of it is left: see list, then destroy", name)
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b) // it never fails
	m.ID, m.Created = hex.EncodeToString(b), time.Now().UTC().Truncate(time.Second)
	m.Resources = []Resource{{VM, "kav-" + name + "-" + m.ID}}
	if err := m.Save(); err != nil {
		m.Close()
		return nil, err
	}
	return m, nil
}

// Open reads the manifest of a sandbox.
func Open(dir, name string) (*Manifest, error) {
	m, err := held(dir, name)
	if err != nil {
		return nil, err
	}
	if err := m.read(); err != nil {
		m.Close()
		return nil, err
	}
	return m, nil
}

// Look reads a manifest that another command may hold: to show it, never to change it.
func Look(dir, name string) (*Manifest, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	m := &Manifest{Name: name, path: filepath.Join(dir, name+".json")}
	return m, m.read()
}

// Names lists the sandboxes that have a manifest.
func Names(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && CheckName(n) == nil {
			names = append(names, n)
		}
	}
	return names, err
}

func held(dir, name string) (*Manifest, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// The file of the lock stays: deleting it would let two commands each hold their own.
	unlock, err := lock(filepath.Join(dir, name+".lock"))
	if err != nil {
		return nil, fmt.Errorf("another command is working on the sandbox %s: %w", name, err)
	}
	return &Manifest{Name: name, path: filepath.Join(dir, name+".json"), unlock: unlock}, nil
}

func (m *Manifest) read() error {
	var b []byte
	err := disk.Retry(func() (err error) {
		b, err = os.ReadFile(m.path)
		return err
	})
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", m.Name, ErrNone)
	}
	if err != nil {
		return err
	}
	name := m.Name
	if err := json.Unmarshal(b, m); err != nil {
		return fmt.Errorf("the manifest %s cannot be read: %w", m.path, err)
	}
	if m.Name != name || m.ID == "" || len(m.Resources) == 0 || m.Resources[0].Kind != VM {
		return fmt.Errorf("the manifest %s is not one of the sandbox %s", m.path, name)
	}
	return nil
}

// VM is the name of the VM in the runtime.
func (m *Manifest) VM() string { return m.Resources[0].ID }

// Add writes a resource, before it is made.
func (m *Manifest) Add(kind, id string) error {
	m.Resources = append(m.Resources, Resource{kind, id})
	return m.Save()
}

// Drop forgets a resource, once it is deleted. The last one is the VM, and takes the manifest with it.
func (m *Manifest) Drop(r Resource) error {
	i := slices.Index(m.Resources, r)
	switch {
	case i < 0:
		return fmt.Errorf("the manifest holds no %s %s", r.Kind, r.ID)
	case i == 0 && len(m.Resources) > 1:
		return errors.New("the VM is the last thing deleted")
	case i == 0:
		return disk.Retry(func() error { return os.Remove(m.path) })
	}
	m.Resources = slices.Delete(m.Resources, i, i+1)
	return m.Save()
}

// Save writes the manifest whole or not at all, and returns once it is on the disk.
func (m *Manifest) Save() error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(m.path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return disk.Replace(m.path+".new", m.path)
}

// Close lets another command hold the sandbox.
func (m *Manifest) Close() { m.unlock() }
