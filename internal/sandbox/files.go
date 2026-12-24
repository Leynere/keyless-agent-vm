package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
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

	// receive writes a file of so many bytes into ~/inbox, whole or not at all.
	receive = `set -e
mkdir -p "$HOME/inbox"
cd "$HOME/inbox"
trap 'rm -f -- "./.$1.part"' EXIT
cat > "./.$1.part"
[ "$(wc -c < "./.$1.part")" -eq "$2" ]
mv -f -- "./.$1.part" "./$1"`

	// transcripts writes the regular files of the folders given. tar says 1 for a file that grew meanwhile. A folder that
	// is a link is not the agent's own: its files would be missed without a word.
	transcripts = `cd "$HOME" || exit 2
list=$(mktemp) || exit 2
trap 'rm -f "$list"' EXIT
for p in "$@"; do
  if [ -L "$p" ]; then exit 3; fi
  if [ -e "$p" ]; then find "$p" -type f -print0 >> "$list" || exit 2; fi
done
tar -cf - --null --no-recursion -T "$list"
[ $? -le 1 ]`

	// unpushed gives a line for each clone of ~/work that holds something its remote does not. A commit that no branch of the
	// remote holds counts if it was made here: by the identity this clone commits with, or as git's own journal (the reflog)
	// says. A tag or a pull request that was fetched, or a shallow clone, holds others. Without a journal, all count.
	// A bare repository counts too, unless it is a file of the clone around it, such as a test's.
	// A branch pushed from a clone of one branch (--depth) is a false alarm: git keeps no trace of the push. What no clone
	// shows is not seen: a folder reached by a link, the commits of a submodule or of a worktree whose folder was deleted.
	unpushed = `[ -d "$HOME/work" ] || exit 0
cd "$HOME/work" || exit 2
find . \( -name .git -prune -o -type f -name HEAD \) -exec sh -c '
g() { git -C "$d" "$@" 2>/dev/null; }
bad=", cannot be read by git"
w=
case $1 in
*/HEAD)
  d=${1%/HEAD}
  [ -d "$d/objects" ] && [ -d "$d/refs" ] || exit 0
  git -C "$d/.." ls-files --error-unmatch -- "${d##*/}/HEAD" >/dev/null 2>&1 && exit 0 ;;
*)
  d=${1%/.git}
  if [ "$(g rev-parse --is-bare-repository)" != true ]; then
    s=$(g status --porcelain --untracked-files=normal --ignore-submodules=none) || w=$bad
    [ -z "$s" ] || w="$w, changes not committed"
  fi ;;
esac
s=$(g for-each-ref refs/stash) || w=$bad
[ -z "$s" ] || w="$w, a stash"
h=$(g rev-parse -q --verify HEAD)
s=$(g rev-list -n 1 $h --branches --tags --not --remotes) || w=$bad
if [ -n "$s" ] && [ -n "$(g reflog --all -n 1 --format=%H)" ]; then
  me=$(g var GIT_COMMITTER_IDENT | sed "s/.*\(<.*>\).*/\1/")
  mine=
  [ -z "$me" ] || mine=$(g rev-list -n 1 --fixed-strings --committer="$me" $h --branches --tags --not --remotes)
  [ -n "$mine" ] || mine=$( {
    g rev-list $h --branches --tags --not --remotes
    g reflog --all --format="%H %gs" | grep -E "^[0-9a-f]+ (commit|rebase|cherry-pick|am|merge|pull|revert|filter-branch)" | grep -vE "^[0-9a-f]+ (merge|pull)[^:]*: Fast-forward$" | cut -d " " -f 1 | sort -u
  } | sort | uniq -d | head -n 1)
  s=$mine
fi
[ -z "$s" ] || w="$w, commits not pushed"
[ -z "$w" ] || printf "%s: %s\n" "$d" "${w#, }"
' sh {} \;`
)

func (m *Manager) unpushed(ctx context.Context, vm string) error {
	ctx, end := context.WithTimeout(ctx, m.Patience.Check)
	defer end()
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
	info, err := inbox.Lstat(file)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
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
	if err := m.Runtime.Run(ctx, f.VM(), from, io.Discard, "sh", "-c", receive, "sh", file, strconv.FormatInt(info.Size(), 10)); err != nil {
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
	return m.usable(name)
}

// pull runs a command that writes a tar archive, and unpacks it into a new folder of the quarantine.
func (m *Manager) pull(ctx context.Context, f *manifest.Manifest, what string, seal transfer.Seal, command []string) (string, error) {
	if err := m.Settings.OnDisk(); err != nil {
		return "", err
	}
	if err := m.sweep(f); err != nil {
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

// sweep deletes what a copy that was killed left in the quarantine. The sandbox is held: no other copy is at work.
func (m *Manager) sweep(f *manifest.Manifest) error {
	entries, err := os.ReadDir(m.Settings.Folders.Quarantine)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), f.Name+"-"+f.ID+"-") && strings.HasSuffix(e.Name(), ".part") {
			errs = append(errs, os.RemoveAll(filepath.Join(m.Settings.Folders.Quarantine, e.Name())))
		}
	}
	return errors.Join(errs...)
}
