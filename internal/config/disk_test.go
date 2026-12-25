package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func onDisk(t *testing.T) (*Settings, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir()) // macOS's own is behind a link
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	s := &Settings{Folders: Folders{Configs: at("configs"), Inbox: at("inbox"), Handover: at("handover"), Quarantine: at("quarantine")}}
	s.ValuesList = filepath.Join(at("configs/lists"), "values.txt")
	if err := os.WriteFile(s.ValuesList, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, root
}

// link makes a link to a folder: a junction on Windows, which needs no right.
func link(t *testing.T, to, at string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", at, to).CombinedOutput(); err != nil { //nolint:gosec // folders of the test
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	if err := os.Symlink(to, at); err != nil {
		t.Fatal(err)
	}
}

func TestOnDisk(t *testing.T) {
	s, _ := onDisk(t)
	if err := s.OnDisk(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(s *Settings, root string){
		"a missing folder": func(s *Settings, root string) { s.Folders.Inbox = filepath.Join(root, "none") },
		"a file":           func(s *Settings, _ string) { s.Folders.Inbox = s.ValuesList },
		"the same folder":  func(s *Settings, _ string) { s.Folders.Inbox = s.Folders.Quarantine },
		"one in another":   func(s *Settings, _ string) { s.Folders.Inbox = filepath.Join(s.Folders.Configs, "lists") },
		"a link": func(s *Settings, root string) {
			link(t, s.Folders.Configs, filepath.Join(root, "l"))
			s.Folders.Inbox = filepath.Join(root, "l")
		},
		"a folder in a link": func(s *Settings, root string) {
			link(t, s.Folders.Configs, filepath.Join(root, "l"))
			s.Folders.Inbox = filepath.Join(root, "l", "lists")
		},
		"a list elsewhere": func(s *Settings, root string) {
			s.ValuesList = filepath.Join(root, "inbox", "v")
			_ = os.WriteFile(s.ValuesList, nil, 0o600)
		},
		"a list that is a dir": func(s *Settings, _ string) { s.ValuesList = filepath.Dir(s.ValuesList) },
		"no list":              func(s *Settings, _ string) { s.ValuesList += "x" },
	} {
		s, root := onDisk(t)
		if change(s, root); s.OnDisk() == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	// What only the disk knows: another spelling of the same folder.
	s, _ = onDisk(t)
	s.Folders.Inbox = strings.ToUpper(s.Folders.Configs)
	if _, err := os.Stat(s.Folders.Inbox); err == nil && s.OnDisk() == nil {
		t.Error("the same folder in capitals is accepted")
	}
}
