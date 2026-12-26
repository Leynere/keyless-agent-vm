// Package vault keeps what the proxy of a sandbox holds: its logins, and the key of its certificate authority. The keychain
// of the CLI's account has one key per sandbox, since Windows' takes 2,560 bytes at most and a Claude login can take more.
// The secrets are files sealed with it.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/Leynere/keyless-agent-vm/internal/disk"
)

const service = "keyless-agent-vm"

// ErrNone says that a sandbox has no vault, or that its vault does not hold this secret.
var ErrNone = errors.New("no such secret")

// Vault is the one of a sandbox.
type Vault struct {
	dir, id string
	seal    cipher.AEAD
}

// The names make paths, and the ones of the keychain's entries.
var name = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func check(what, text string) error {
	if !name.MatchString(text) {
		return fmt.Errorf("%q cannot name a %s", text, what)
	}
	return nil
}

// New makes the vault of a sandbox, by the name of its VM, which no other had.
func New(dir, id string) (*Vault, error) {
	if err := check("vault", id); err != nil {
		return nil, err
	}
	switch _, err := keyring.Get(service, id); {
	case err == nil:
		return nil, fmt.Errorf("the keychain has a key for %s already", id)
	case !errors.Is(err, keyring.ErrNotFound):
		return nil, fmt.Errorf("the keychain does not answer: %w", err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key) // it never fails
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := keyring.Set(service, id, base64.StdEncoding.EncodeToString(key)); err != nil {
		return nil, fmt.Errorf("the keychain did not take the key: %w", err)
	}
	return open(dir, id, key)
}

// Open opens the vault of a sandbox.
func Open(dir, id string) (*Vault, error) {
	if err := check("vault", id); err != nil {
		return nil, err
	}
	text, err := keyring.Get(service, id)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, fmt.Errorf("%s: %w in the keychain of this account", id, ErrNone)
	}
	if err != nil {
		return nil, fmt.Errorf("the keychain does not answer: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != 32 { // the cause could quote it
		return nil, fmt.Errorf("the key of %s in the keychain is not one of this program", id)
	}
	return open(dir, id, key)
}

func open(dir, id string, key []byte) (*Vault, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	seal, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{dir, id, seal}, nil
}

func (v *Vault) path(secret string) string { return filepath.Join(v.dir, v.id+"."+secret) }

// Holds says whether the file of a secret is there, also when the key that opens it is gone.
func Holds(dir, id, secret string) (bool, error) {
	if err := errors.Join(check("vault", id), check("secret", secret)); err != nil {
		return false, err
	}
	_, err := os.Lstat(filepath.Join(dir, id+"."+secret))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// about ties a sealed file to its sandbox and its name: one put in the place of another does not open.
func (v *Vault) about(secret string) []byte { return []byte(v.id + "." + secret) }

// Get gives a secret.
func (v *Vault) Get(secret string) ([]byte, error) {
	if err := check("secret", secret); err != nil {
		return nil, err
	}
	var b []byte
	err := disk.Retry(func() (err error) {
		b, err = os.ReadFile(v.path(secret))
		return err
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s of %s: %w", secret, v.id, ErrNone)
	}
	if err != nil {
		return nil, err
	}
	changed := fmt.Errorf("%s was changed, or is not of this sandbox", v.path(secret))
	n := v.seal.NonceSize()
	if len(b) < n {
		return nil, changed
	}
	if b, err = v.seal.Open(nil, b[:n], b[n:], v.about(secret)); err != nil {
		return nil, changed
	}
	return b, nil
}

// Put writes a secret whole or not at all, and returns once it is on the disk. One program at a time writes a secret.
func (v *Vault) Put(secret string, value []byte) error {
	if err := check("secret", secret); err != nil {
		return err
	}
	to := v.path(secret)
	f, err := os.OpenFile(to+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // both names are checked
	if err != nil {
		return err
	}
	nonce := make([]byte, v.seal.NonceSize()) // a new one each time, at the start of the file
	_, _ = rand.Read(nonce)                   // it never fails
	_, err = f.Write(v.seal.Seal(nonce, nonce, value, v.about(secret)))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return disk.Replace(to+".new", to)
}

// Drop deletes a secret. One that is not there is no error.
func (v *Vault) Drop(secret string) error {
	if err := check("secret", secret); err != nil {
		return err
	}
	return remove(v.path(secret))
}

// Delete deletes the vault of a sandbox: its key first, without which the files say nothing. One that does not exist is no
// error, so that destroy can run twice.
func Delete(dir, id string) error {
	if err := check("vault", id); err != nil {
		return err
	}
	if err := keyring.Delete(service, id); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("the keychain did not delete the key: %w", err)
	}
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	errs := []error{err}
	for _, f := range files {
		if strings.HasPrefix(f.Name(), id+".") {
			errs = append(errs, remove(filepath.Join(dir, f.Name())))
		}
	}
	return errors.Join(errs...)
}

func remove(path string) error {
	err := disk.Retry(func() error { return os.Remove(path) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Store is one secret of a vault, for the code that keeps a single one.
type Store struct {
	*Vault
	Secret string
}

// Load gives the secret, or nothing when there is none yet.
func (s Store) Load() ([]byte, error) {
	b, err := s.Get(s.Secret)
	if errors.Is(err, ErrNone) {
		return nil, nil
	}
	return b, err
}

// Save replaces the secret.
func (s Store) Save(b []byte) error { return s.Put(s.Secret, b) }

// Delete deletes the secret, and leaves the vault.
func (s Store) Delete() error { return s.Drop(s.Secret) }
