package disk

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRealDrive(t *testing.T) {
	dir := t.TempDir()
	if err := RealDrive(filepath.VolumeName(dir)); err != nil {
		t.Error(err)
	}
	for _, letter := range []string{"R:", "S:", "T:", "U:", "V:"} {
		if exec.Command("subst", letter, dir).Run() != nil { //nolint:gosec // letters of the test
			continue // taken
		}
		defer exec.Command("subst", letter, "/D").Run() //nolint:errcheck,gosec // the end
		if err := RealDrive(letter); err == nil {
			t.Error("a drive that stands for a folder is accepted")
		}
		return
	}
	t.Skip("no free letter")
}
