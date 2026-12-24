package manifest

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestManifest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if names, err := Names(dir); err != nil || len(names) > 0 {
		t.Fatalf("%v, %v", names, err)
	}
	m, err := New(dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.VM(), "kav-dev-") || m.Ready {
		t.Errorf("%+v", m)
	}
	if _, err := Open(dir, "dev"); err == nil {
		t.Error("two commands hold the same sandbox")
	}
	if other, err := New(dir, "other"); err != nil {
		t.Errorf("another sandbox is held too: %v", err)
	} else {
		other.Close()
	}
	if err := m.Add("token", "42"); err != nil {
		t.Fatal(err)
	}
	if seen, err := Look(dir, "dev"); err != nil || len(seen.Resources) != 2 {
		t.Errorf("a resource is not on the disk once added: %v, %v", seen, err)
	}
	m.Close()
	if _, err := New(dir, "dev"); err == nil {
		t.Error("a manifest is written over")
	}
	if m, err = Open(dir, "dev"); err != nil {
		t.Fatal(err)
	}
	if names, err := Names(dir); err != nil || !slices.Equal(names, []string{"dev", "other"}) {
		t.Errorf("%v, %v", names, err)
	}
	if err := m.Drop(m.Resources[0]); err == nil {
		t.Error("the VM is dropped before the rest")
	}
	if err := m.Drop(Resource{"token", "43"}); err == nil {
		t.Error("what is not there is dropped")
	}
	for _, r := range []Resource{{"token", "42"}, {VM, m.VM()}} {
		if err := m.Drop(r); err != nil {
			t.Fatal(err)
		}
	}
	m.Close()
	if _, err := Open(dir, "dev"); !errors.Is(err, ErrNone) {
		t.Errorf("%v", err)
	}
	again, err := New(dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.ID == m.ID {
		t.Error("the same id twice")
	}
}

func TestBroken(t *testing.T) {
	dir := t.TempDir()
	for _, text := range []string{"", "{", "{}", `{"name":"other","id":"1","resources":[{"kind":"vm","id":"x"}]}`, `{"name":"dev","id":"1","resources":[{"kind":"token","id":"x"}]}`} {
		if err := os.WriteFile(filepath.Join(dir, "dev.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if m, err := Open(dir, "dev"); err == nil {
			m.Close()
			t.Errorf("%q is read as a manifest", text)
		}
	}
}

func TestNames(t *testing.T) {
	for _, n := range []string{"", "..", "../x", `a\b`, "a/b", "A", "nul", "com1", "settings", "1a", "-a", "a-", "a--b", "a.b", "a\n", strings.Repeat("a", 33)} {
		if err := CheckName(n); err == nil {
			t.Errorf("%q is accepted", n)
		}
		if _, err := New(t.TempDir(), n); err == nil {
			t.Errorf("%q makes a file", n)
		}
	}
}
