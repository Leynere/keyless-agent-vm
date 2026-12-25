// Package transfer holds the checks of cp, the only way files move between my machine and a sandbox (docs/plan.md, "File
// transfer"). What comes out was written by an agent with full control of its VM, so every byte read here is hostile.
package transfer

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Leynere/keyless-agent-vm/internal/disk"
)

// Limits caps one copy, so a sandbox cannot fill my disk.
type Limits struct {
	Bytes   int64 // of all the files together, once unpacked
	Entries int   // files and folders, those that only a path names included
}

const sealed = ".age" // added to the name of a file that is encrypted

// Seal encrypts what is written to it, until it is closed.
type Seal func(io.Writer) (io.WriteCloser, error)

// Out reads the tar archive that a sandbox sends and makes the folder to from it. It writes only regular files and
// folders, into staging, a new folder on the same drive that nothing else reads; to appears once the whole archive has
// passed and r has ended without an error. With seal, which can be nil, each file is encrypted before it touches the disk,
// and its name gets .age. On any refusal the copy stops, staging is deleted and to does not exist.
func Out(r io.Reader, staging, to string, limits Limits, seal Seal) (err error) {
	if _, err := os.Lstat(to); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: it already exists, or cannot be looked at", to)
	}
	if err := os.Mkdir(staging, 0o750); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(staging))
		}
	}()
	if err := unpack(r, staging, limits, seal); err != nil {
		return err
	}
	return disk.Replace(staging, to)
}

func unpack(r io.Reader, staging string, limits Limits, seal Seal) error {
	// A Root refuses by itself a path that leaves it, links included: a second barrier after parts.
	root, err := os.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer root.Close() //nolint:errcheck // every file is closed on its own
	u := unpacker{seal: seal, root: root, staging: staging, left: limits.Bytes, room: limits.Entries, seen: map[string]string{}, folders: folders{}}
	archive := tar.NewReader(r)
	for entries := 0; ; entries++ {
		h, err := archive.Next()
		if errors.Is(err, io.EOF) {
			// The archive says that it ends. The command that sends it says whether it did all its work.
			n, err := io.Copy(io.Discard, io.LimitReader(r, padding+1))
			if err == nil && n > padding {
				err = errors.New("it goes on after its end")
			}
			if err != nil {
				return fmt.Errorf("the sandbox's archive cannot be read: %w", err)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("the sandbox's archive cannot be read: %w", err)
		}
		if entries == limits.Entries {
			return fmt.Errorf("the copy holds more than %d files and folders", limits.Entries)
		}
		if err := u.entry(h, archive); err != nil {
			return err
		}
	}
}

const padding = 1 << 20 // tar fills its last block with zeros: 10 KB by default

type unpacker struct {
	seal    Seal
	root    *os.Root
	staging string
	left    int64             // bytes that can still be written
	room    int               // files and folders that can still be made
	seen    map[string]string // the entries written, by folded path: "" for a file, the path as written for a folder
	folders folders
}

func (u *unpacker) entry(h *tar.Header, content io.Reader) error {
	refuse := func(err error) error { return &Refused{h.Name, err} }
	if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
		return refuse(errors.New("only regular files and folders are copied, no link and no device"))
	}
	names, err := parts(h.Name)
	if err != nil {
		return refuse(err)
	}
	if len(names) == 0 {
		if h.Typeflag == tar.TypeDir {
			return nil // the copied folder itself
		}
		return refuse(errors.New("it has no name"))
	}
	for i := range names {
		last := i == len(names)-1
		path, folder := strings.Join(names[:i+1], "/"), fold(strings.Join(names[:i], "/"))
		before, seen := u.seen[fold(path)]
		if isFolder := !last || h.Typeflag == tar.TypeDir; isFolder && seen && before == path {
			continue // a folder named again, or by what it holds
		}
		if seen {
			return refuse(errors.New("the archive holds it twice, or under two spellings that Windows takes for one"))
		}
		if u.room--; u.room < 0 {
			return refuse(errors.New("the copy holds too many files and folders"))
		}
		if err := u.folders.add(folder, fold(names[i])); err != nil {
			return refuse(err)
		}
		if last && h.Typeflag == tar.TypeReg {
			u.seen[fold(path)] = ""
			return u.file(h, path, content)
		}
		u.seen[fold(path)] = path
		if err := u.root.Mkdir(filepath.FromSlash(path), 0o750); err != nil {
			return err
		}
	}
	return nil
}

func (u *unpacker) file(h *tar.Header, path string, content io.Reader) (err error) {
	if h.Size > u.left {
		return &Refused{h.Name, errors.New("the copy is over its size limit")}
	}
	if u.seal != nil {
		path += sealed
		if name := path[strings.LastIndex(path, "/")+1:]; len(name) > maxName {
			return &Refused{h.Name, fmt.Errorf("its name is too long once encrypted (%s is added to it): shorten it to %d bytes in the sandbox", sealed, maxName-len(sealed))}
		}
	}
	f, err := u.root.OpenFile(filepath.FromSlash(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := markDownloaded(filepath.Join(u.staging, filepath.FromSlash(path))); err != nil {
		return fmt.Errorf("the file cannot be marked as downloaded from the internet: %w", err)
	}
	// The size of the header is what the reader gives at most, holes of a sparse file included.
	var to io.WriteCloser = nopCloser{f}
	if u.seal != nil {
		if to, err = u.seal(f); err != nil {
			return err
		}
	}
	n, err := io.Copy(to, content)
	u.left -= n
	if err != nil {
		return fmt.Errorf("the sandbox's archive cannot be read: %w", err)
	}
	if err := to.Close(); err != nil || u.seal == nil { // it writes the end of what is encrypted
		return err
	}
	return errors.Join(f.Sync(), disk.SyncAbove(f.Name())) // what is sealed is kept: its VM is about to be deleted
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }
