package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
)

var _ claudecode.Store = Store{}

const one, two = "kav-one-0a1b2c3d", "kav-one-0a1b2c3d-2"

func fresh(t *testing.T, id, dir string) *Vault {
	t.Helper()
	v, err := New(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVault(t *testing.T) {
	keyring.MockInit()
	dir := filepath.Join(t.TempDir(), "[a]") // what a pattern would misread
	v, other := fresh(t, one, dir), fresh(t, two, dir)
	value := bytes.Repeat([]byte("a secret "), 50_000) // more than Windows' keychain takes
	for _, b := range [][]byte{[]byte("first"), {}, value} {
		if err := v.Put("claude", b); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(v.Put("proxy", []byte("p")), other.Put("claude", []byte("other"))); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(dir, one+".proxy"))
	if err := v.Put("proxy", []byte("p")); err != nil {
		t.Fatal(err)
	}
	if second, _ := os.ReadFile(filepath.Join(dir, one+".proxy")); len(first) == 0 || bytes.Equal(first[:12], second[:12]) {
		t.Error("the same nonce twice")
	}
	again, err := Open(dir, one)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := again.Get("claude"); err != nil || !bytes.Equal(b, value) {
		t.Errorf("%d bytes, %v", len(b), err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 3 {
		t.Errorf("%d files, %v", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil || bytes.Contains(b, []byte("secret")) || bytes.Contains(b, []byte("other")) {
			t.Errorf("%s holds a secret in the clear, or cannot be read (%v)", f.Name(), err)
		}
	}
	if _, err := New(dir, one); err == nil {
		t.Error("the vault of a sandbox was made twice, and its key replaced")
	}

	for range 2 { // destroy can run twice
		if err := Delete(dir, one); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(dir, one); !errors.Is(err, ErrNone) {
		t.Errorf("the key is still there: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("%d files left, not the other sandbox's only", len(left))
	}
	if b, err := other.Get("claude"); err != nil || string(b) != "other" {
		t.Errorf("the other sandbox lost its secret: %v", err)
	}
	if err := Delete(filepath.Join(dir, "none"), "kav-none"); err != nil {
		t.Error(err)
	}
}

func TestRefuses(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	v, other := fresh(t, one, dir), fresh(t, two, dir)
	if err := errors.Join(v.Put("claude", []byte("a")), v.Put("proxy", []byte("b")), other.Put("claude", []byte("c"))); err != nil {
		t.Fatal(err)
	}
	sealed := func(from string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, from))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	flipped := sealed(one + ".claude")
	flipped[len(flipped)-1] ^= 1
	for what, b := range map[string][]byte{
		"another secret":    sealed(one + ".proxy"),
		"another sandbox's": sealed(two + ".claude"),
		"a changed file":    flipped,
		"a cut file":        flipped[:5],
		"an empty file":     nil,
	} {
		if err := os.WriteFile(filepath.Join(dir, one+".claude"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Get("claude"); err == nil || errors.Is(err, ErrNone) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "../x", "a/b", `a\b`, "A", "a.b", "a:b", "-a"} {
		_, made := New(dir, bad)
		_, opened := Open(dir, bad)
		_, got := v.Get(bad)
		for i, err := range []error{made, opened, got, v.Put(bad, nil), v.Drop(bad), Delete(dir, bad)} {
			if err == nil || errors.Is(err, ErrNone) {
				t.Errorf("%q passes as a name (%d)", bad, i)
			}
		}
	}
	if err := keyring.Set(service, one, "not a key"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, one); err == nil || strings.Contains(err.Error(), "not a key") {
		t.Error(err)
	}
}

func TestKeychainFailing(t *testing.T) {
	broken := errors.New("locked")
	keyring.MockInitWithError(broken)
	defer keyring.MockInit()
	dir := t.TempDir()
	_, made := New(dir, one)
	_, opened := Open(dir, one)
	for _, err := range []error{made, opened, Delete(dir, one)} {
		if !errors.Is(err, broken) || errors.Is(err, ErrNone) {
			t.Error(err)
		}
	}
}

func TestStore(t *testing.T) {
	keyring.MockInit()
	s := Store{fresh(t, one, t.TempDir()), "claude"}
	if b, err := s.Load(); b != nil || err != nil {
		t.Errorf("%q, %v", b, err)
	}
	if err := s.Save([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Load(); string(b) != "x" || err != nil {
		t.Errorf("%q, %v", b, err)
	}
	if err := errors.Join(s.Delete(), s.Delete()); err != nil {
		t.Error(err)
	}
	if b, err := s.Load(); b != nil || err != nil {
		t.Errorf("%q, %v", b, err)
	}
	if err := os.WriteFile(s.path("claude"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Error("a file that does not open passes for none")
	}
}

// TestRealKeychain uses the keychain of whoever runs it, for an instant: KAV_REAL_KEYCHAIN=1.
func TestRealKeychain(t *testing.T) {
	if os.Getenv("KAV_REAL_KEYCHAIN") != "1" {
		t.Skip("writes in this account's keychain: KAV_REAL_KEYCHAIN=1")
	}
	const id = "kav-test-of-the-vault"
	dir := t.TempDir()
	v, err := New(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := Delete(dir, id); err != nil {
			t.Error(err)
		}
		if _, err := Open(dir, id); !errors.Is(err, ErrNone) {
			t.Error("the key is still in the keychain:", err)
		}
	}()
	if err := v.Put("claude", []byte("x")); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := again.Get("claude"); err != nil || string(b) != "x" {
		t.Errorf("%q, %v", b, err)
	}
}
