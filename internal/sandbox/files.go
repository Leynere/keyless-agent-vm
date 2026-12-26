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
	// probe sends the self-test's value to its proxy, as any program of the VM would send a request.
	probe = `exec curl -fsS -m 20 -o /dev/null -H "$2" -- "$1"`

	// send writes one file or folder as a tar archive.
	send = `cd "$HOME" && cd -- "$(dirname -- "$1")" && exec tar -cf - -- "./$(basename -- "$1")"`

	// receive writes a file of so many bytes into ~/inbox, whole or not at all. mv would put it inside a folder of its name.
	receive = `set -e
mkdir -p "$HOME/inbox"
cd "$HOME/inbox"
trap 'rm -f -- "./.$1.part"' EXIT
cat > "./.$1.part"
[ "$(wc -c < "./.$1.part")" -eq "$2" ]
[ ! -d "./$1" ]
mv -f -- "./.$1.part" "./$1"`

	// transcripts writes the regular files of the folders given. tar says 1 for a file that grew meanwhile. A folder that
	// is a link is not the agent's own: its files would be missed without a word. So would those of a folder that only looks
	// absent, since the one above it is closed to the agent's user. A file that has two names (a hard link) is sent under
	// both, as a regular file: a link would refuse the whole archive.
	transcripts = `cd "$HOME" || exit 2
list=$(mktemp) || exit 2
trap 'rm -f "$list"' EXIT
for p in "$@"; do
  if [ -L "$p" ]; then exit 3; fi
  if [ -e "$p" ]; then find "$p" -type f -print0 >> "$list" || exit 2; continue; fi
  while [ ! -e "$p" ]; do p=$(dirname -- "$p"); done
  if [ -d "$p" ] && [ ! -x "$p" ]; then exit 4; fi
done
tar -cf - --hard-dereference --null --no-recursion -T "$list"
[ $? -le 1 ]`

	// unpushed gives a line for each clone of ~/work that holds something its remote does not. A commit is safe if a remote
	// holds it now, which the remote is asked, or if git's journal (the reflog) says that it came from there and was not made
	// here: a pull request changed since, or the old commit of a shallow clone. Any other counts, whoever made it and however.
	// A bare repository is looked at too, unless it is a file of the clone around it, such as a test's. A folder closed to
	// the agent's user, such as the data of a database in a container, is searched for clones with sudo, and named if it holds
	// one or if sudo cannot tell. In a clone, it is also named unless git ignores it: git status exits well without a word of
	// what it could not read there. git check-ignore never takes a folder that holds a tracked file for an ignored one.
	//
	// git status hides the changes of a file flagged skip-worktree or assume-unchanged. Such files are compared through an
	// index of their own, without the flags. One that is not there is no work: a sparse checkout leaves most of them out.
	//
	// The locale is C, where any byte is text: in another, grep drops the names and messages that are not valid there.
	//
	// Nor does it follow git replace and the older grafts, which can put a commit of here behind one that the remote holds.
	//
	// It needs the network: without it, a commit that only the remote can answer for counts. So does a commit fetched by its
	// number, and a branch pushed from a shallow clone that somebody continued.
	//
	// Not seen: files that git ignores, commits that no branch or tag holds, a branch that was deleted or overwritten on the
	// remote since the last fetch, a folder reached by a link, the commits of a submodule or of a worktree whose folder was
	// deleted, that a remote is itself a folder of the VM, and new files where core.bare was set by hand in a clone whose .git
	// is elsewhere and that never held anything.
	unpushed = `export LC_ALL=C GIT_NO_REPLACE_OBJECTS=1 GIT_GRAFT_FILE=/dev/null
[ -d "$HOME/work" ] || exit 0
cd "$HOME/work" || exit 2
find . \( -type d \( ! -readable -o ! -executable \) -prune -o -name .git -prune -o -type f -name HEAD \) -exec sh -c '
if [ -d "$1" ] && ! { [ -r "$1" ] && [ -x "$1" ]; }; then
  s=$(sudo -n find "$1" \( -name .git -o -type f -name HEAD \) -print -quit 2>/dev/null) && [ -z "$s" ] ||
    { printf "%s: cannot be read, and may hold a clone\n" "$1"; exit; }
  d=${1%/*}
  [ "$(git -C "$d" rev-parse --is-inside-work-tree 2>/dev/null)" != true ] || git -C "$d" check-ignore -q -- "./${1##*/}" 2>/dev/null ||
    printf "%s: cannot be read, and may hold changes not committed\n" "$1"
  exit 0
fi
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
  # Worktrees around a bare repository: a .git file, and no index. core.bare alone can be set in any clone.
  if [ -d "$d/.git" ] || [ "$(g rev-parse --is-bare-repository)" != true ] || [ -e "$(g rev-parse --absolute-git-dir)/index" ]; then
    s=$(g status --porcelain --untracked-files=normal --ignore-submodules=none) || w=$bad
    [ -z "$s" ] || w="$w, changes not committed"
    if g ls-files -v | grep -q "^[a-zS] "; then
      t=$(mktemp -d) || { printf "%s: cannot be checked, no temporary folder\n" "$d"; exit; }
      s=$(g ls-files -z -v -s | grep -z "^[a-zS] " | cut -z -b 3- | GIT_INDEX_FILE=$t/index git -C "$d" update-index -z --index-info 2>/dev/null &&
        GIT_INDEX_FILE=$t/index git -C "$d" diff --name-only --diff-filter=d --ignore-submodules=none 2>/dev/null) || w=$bad
      rm -rf "$t"
      [ -z "$s" ] || w="$w, changes not committed that git status hides (see git ls-files -v)"
    fi
  fi ;;
esac
s=$(g for-each-ref refs/stash) || w=$bad
[ -z "$s" ] || w="$w, a stash"
h=$(g rev-parse -q --verify HEAD)
s=$(g rev-list -n 1 $h --branches --tags --not --remotes) || w=$bad
if [ -n "$s" ]; then
  names=$(g remote | grep -E "^[A-Za-z0-9_-]+$" | paste -s -d "|" -)
  made=$(g reflog --all --format="%H %gs" | grep -E "^[0-9a-f]+ (commit|rebase|cherry-pick|am|merge|pull|revert|filter-branch)" |
    grep -vE "^[0-9a-f]+ ((merge|pull)[^:]*: Fast-forward|[^:]*\(start\): checkout .*|[^:]*\(finish\): .*)$" | cut -d " " -f 1 | sort -u)
  held=$(
    g remote | while IFS= read -r r; do
      GIT_TERMINAL_PROMPT=0 timeout -k 2 10 git -C "$d" ls-remote "$r" </dev/null 2>/dev/null || echo silent
    done | cut -f 1
    {
      g reflog --remotes --format="%H %gs" | grep -E "^[0-9a-f]+ (clone|fetch|pull|remote update)[ :]"
      g reflog --all --format="%H %gs" | grep -E "^[0-9a-f]+ (clone: from |(fetch|pull)( -[^ ]+)* (${names:-/})[ :].*: ([Ff]ast-forward|forced-update|storing (head|ref|tag))$)"
    } | cut -d " " -f 1 | sort -u | { cat; printf "%s\n" "$made" "$made"; } | sort | uniq -u
  )
  s=$(printf "%s\n" "$held" | sort -u | GIT_NO_LAZY_FETCH=1 git -C "$d" cat-file --batch-check 2>/dev/null | sed -n -E "s/^([0-9a-f]+) (commit|tag) .*/^\1/p" |
    g rev-list -n 1 --stdin $h --branches --tags --not --remotes) || w=$bad
  if [ -n "$s" ]; then
    w="$w, commits not pushed"
    case $held in *silent*) w="$w (a remote did not answer)" ;; esac
  fi
fi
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

// capped keeps the start of what a VM says. Its buffer is not embedded: io.Copy would fill it through its ReadFrom.
type capped struct{ kept bytes.Buffer }

func (c *capped) Write(b []byte) (int, error) {
	if room := 16<<10 - c.kept.Len(); room > 0 {
		c.kept.Write(b[:min(room, len(b))])
	}
	return len(b), nil
}

func (c *capped) String() string { return c.kept.String() }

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
	f, err := m.work(ctx, name)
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
	f, err := m.work(ctx, name)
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
func (m *Manager) work(ctx context.Context, name string) (*manifest.Manifest, error) {
	if err := m.Settings.OnDisk(); err != nil {
		return nil, err
	}
	return m.usable(ctx, name)
}

// pull runs a command that writes a tar archive, and unpacks it into a new folder of the quarantine.
func (m *Manager) pull(ctx context.Context, f *manifest.Manifest, what string, seal transfer.Seal, command []string) (string, error) {
	if err := m.Settings.OnDisk(); err != nil {
		return "", err
	}
	if err := m.sweep(f); err != nil {
		return "", err
	}
	to := m.folder(f, what)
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

// folder names a new folder of the quarantine.
func (m *Manager) folder(f *manifest.Manifest, what string) string {
	return filepath.Join(m.Settings.Folders.Quarantine, fmt.Sprintf("%s-%s-%s-%s", f.Name, f.ID, what, time.Now().UTC().Format("20060102-150405.000")))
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
