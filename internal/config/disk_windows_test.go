package config

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// A letter made by subst hides that the inbox is inside the configs.
func TestOnDiskSubst(t *testing.T) {
	s, _ := onDisk(t)
	for _, letter := range []string{"W:", "X:", "Y:", "Z:"} {
		if exec.Command("subst", letter, filepath.Join(s.Folders.Configs, "lists")).Run() != nil { //nolint:gosec // letters of the test
			continue // taken
		}
		defer exec.Command("subst", letter, "/D").Run() //nolint:errcheck,gosec // the end
		s.Folders.Inbox = letter + `\`
		if err := s.OnDisk(); err == nil {
			t.Error("a folder of a drive that stands for another is accepted")
		}
		return
	}
	t.Skip("no free letter")
}
