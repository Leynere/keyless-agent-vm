package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/Leynere/keyless-agent-vm/internal/manifest"
	"github.com/Leynere/keyless-agent-vm/internal/transfer"
)

// The scripts that run in a VM. Its root can change what they say: they prevent my mistakes, not an attack, and what they
// send is checked as hostile. What varies is an argument, never a part of the script.
const (
	// send writes one file or folder as a tar archive.
	send = `cd "$HOME" && cd -- "$(dirname -- "$1")" && exec tar -cf - -- "./$(basename -- "$1")"`

	// receive writes a file into ~/inbox, whole or not at all.
	receive = `set -e
mkdir -p "$HOME/inbox"
cd "$HOME/inbox"
cat > "./.$1.part"
mv -f -- "./.$1.part" "./$1"`

	// transcripts writes the regular files of the folders given. tar says 1 for a file that grew meanwhile.
	transcripts = `cd "$HOME" || exit 2
for p in "$@"; do if [ -e "$p" ]; then find "$p" -type f -print0 || exit 2; fi; done > "/tmp/kav-list.$$" || exit 2
tar -cf - --null --no-recursion -T "/tmp/kav-list.$$"
s=$?
rm -f "/tmp/kav-list.$$"
[ "$s" -le 1 ]`

	// unpushed gives a line for each clone of ~/work that holds something its remote does not.
	unpushed = `[ -d "$HOME/work" ] || exit 0
cd "$HOME/work" || exit 2
find . -name .git -prune -exec sh -c '
d=${1%/.git}
w=
s=$(git -C "$d" status --porcelain 2>&1) || w=", cannot be read by git"
[ -z "$w" ] && [ -n "$s" ] && w=", changes not committed"
[ -n "$(git -C "$d" stash list 2>/dev/null)" ] && w="$w, a stash"
h=$(git -C "$d" rev-parse -q --verify HEAD 2>/dev/null)
[ -n "$(git -C "$d" rev-list -n 1 $h --branches --not --remotes 2>/dev/null)" ] && w="$w, commits not pushed"
[ -z "$w" ] || printf "%s: %s\n" "$d" "${w#, }"
' sh {} \;`
)

func (m *Manager) unpushed(ctx context.Context, vm string) error {
	var said capped
	if err := m.Runtime.Run(ctx, vm, nil, &said, "sh", "-c", unpushed); err != nil {
		return fmt.Errorf("~/work was not checked for unpushed work: %w", err)
	}
	if text := strings.TrimSpace(plain(said.String())); text != "" {
		return fmt.Errorf("there is unpushed work in ~/work:\n%s", text)
	}
	return nil
}

// capped keeps the start of what a VM says.
type capped struct{ bytes.Buffer }

func (c *capped) Write(b []byte) (int, error) {
	if room := 16<<10 - c.Len(); room > 0 {
		c.Buffer.Write(b[:min(room, len(b))])
	}
	return len(b), nil
}

// plain replaces what could drive the terminal that shows a text, or make it look like another.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) && r != unicode.ReplacementChar {
			return r
		}
		return '?'
	}, s)
}

// CopyIn copies a file of the inbox into ~/inbox of a sandbox, then deletes it from the inbox.
func (m *Manager) CopyIn(ctx context.Context, name, file string) error {
	f, err := m.work(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if file == "" || file != filepath.Base(file) || strings.HasPrefix(file, ".") || plain(file) != file || strings.ContainsAny(file, "/\\\n") {
		return fmt.Errorf("%q: give the plain name of a file that is in %s", file, m.Settings.Folders.Inbox)
	}
	inbox, err := os.OpenRoot(m.Settings.Folders.Inbox)
	if err != nil {
		return err
	}
	defer inbox.Close() //nolint:errcheck // only read
	if info, err := inbox.Lstat(file); err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: only a regular file is copied, no folder and no link", file)
	}
	from, err := inbox.Open(file)
	if err != nil {
		return err
	}
	defer from.Close() //nolint:errcheck // only read
	if err := transfer.In(from); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if _, err := from.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := m.Runtime.Run(ctx, f.VM(), from, io.Discard, "sh", "-c", receive, "sh", file); err != nil {
		return err
	}
	return errors.Join(from.Close(), inbox.Remove(file))
}

// CopyOut copies a file or a folder of a sandbox into a new folder of the quarantine, and gives it. The path starts from
// the home folder of the VM's user.
func (m *Manager) CopyOut(ctx context.Context, name, path string) (string, error) {
	f, err := m.work(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if path == "" {
		return "", errors.New("give the path of a file or a folder of the sandbox")
	}
	return m.pull(ctx, f, "cp", nil, []string{"sh", "-c", send, "sh", path})
}

// work opens a sandbox to copy files, once the folders are known to be apart.
func (m *Manager) work(name string) (*manifest.Manifest, error) {
	if err := m.Settings.OnDisk(); err != nil {
		return nil, err
	}
	return m.open(name)
}

// pull runs a command that writes a tar archive, and unpacks it into a new folder of the quarantine.
func (m *Manager) pull(ctx context.Context, f *manifest.Manifest, what string, seal transfer.Seal, command []string) (string, error) {
	if err := m.Settings.OnDisk(); err != nil {
		return "", err
	}
	to := filepath.Join(m.Settings.Folders.Quarantine, fmt.Sprintf("%s-%s-%s-%s", f.Name, f.ID, what, time.Now().UTC().Format("20060102-150405.000")))
	ctx, stop := context.WithCancel(ctx)
	r, w := io.Pipe()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		// Its error reaches the reader, so that an archive cut short is refused.
		_ = w.CloseWithError(m.Runtime.Run(ctx, f.VM(), nil, w, command...))
	}()
	err := transfer.Out(r, to+".part", to, limits, seal)
	stop()
	_ = r.Close()
	<-ended
	if err != nil {
		return "", err
	}
	return to, nil
}
