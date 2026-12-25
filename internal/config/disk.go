package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/Leynere/keyless-agent-vm/internal/disk"
)

// OnDisk checks the folders as they are on the disk, where ParseSettings only reads their names: a link, a short name of
// Windows or a second drive letter can make two of them the same one. No link is allowed anywhere in their paths.
func (s *Settings) OnDisk() error {
	folders := []struct{ key, path string }{
		{"folders.configs", s.Folders.Configs},
		{"folders.inbox", s.Folders.Inbox},
		{"folders.handover", s.Folders.Handover},
		{"folders.quarantine", s.Folders.Quarantine},
	}
	above := make([][]fs.FileInfo, len(folders))
	for i, f := range folders {
		var err error
		if above[i], err = chain(f.path); err != nil {
			return fmt.Errorf("%s: %w", f.key, err)
		}
	}
	for i, f := range folders {
		for j, g := range folders {
			if i != j && holds(above[i], above[j][0]) {
				return fmt.Errorf("%s and %s: on the disk, one is the other, or is inside it", g.key, f.key)
			}
		}
	}
	list, err := os.Lstat(s.ValuesList)
	if err != nil {
		return fmt.Errorf("valuesList: %w", err)
	}
	if !list.Mode().IsRegular() {
		return errors.New("valuesList: it is not a regular file")
	}
	in, err := chain(filepath.Dir(s.ValuesList))
	if err != nil {
		return fmt.Errorf("valuesList: %w", err)
	}
	if !holds(in, above[0][0]) {
		return errors.New("valuesList: on the disk, it is not in folders.configs")
	}
	return nil
}

func holds(above []fs.FileInfo, folder fs.FileInfo) bool {
	return slices.ContainsFunc(above, func(a fs.FileInfo) bool { return os.SameFile(a, folder) })
}

// chain gives a folder and all those above it.
func chain(path string) ([]fs.FileInfo, error) {
	var out []fs.FileInfo
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 { // a junction of Windows is irregular
			return nil, fmt.Errorf("%s is a link, or not a folder: write the real path", path)
		}
		out = append(out, info)
		up := filepath.Dir(path)
		if up == path {
			return out, disk.RealDrive(filepath.VolumeName(path))
		}
		path = up
	}
}
