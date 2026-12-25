package transfer

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type entry struct {
	name, content string
	kind          byte // a regular file when 0
}

func archive(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: 0o777, Size: int64(len(e.content))}
		switch e.kind {
		case 0:
			h.Typeflag = tar.TypeReg
		case tar.TypeSymlink, tar.TypeLink:
			h.Linkname = "/etc/passwd"
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, e.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

var limits = Limits{Bytes: 1000, Entries: 20}

// out copies an archive, and gives the folder made and what it holds.
func out(t testing.TB, b []byte) (string, []string, error) {
	t.Helper()
	dir := t.TempDir()
	staging, to := filepath.Join(dir, "staging"), filepath.Join(dir, "to")
	err := Out(bytes.NewReader(b), staging, to, limits, nil)
	if _, serr := os.Lstat(staging); !errors.Is(serr, fs.ErrNotExist) {
		t.Errorf("staging is left behind: %v", serr)
	}
	var found []string
	_ = filepath.WalkDir(to, func(path string, _ fs.DirEntry, err error) error {
		if err == nil && path != to {
			rel, _ := filepath.Rel(to, path)
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if _, serr := os.Lstat(to); err != nil && !errors.Is(serr, fs.ErrNotExist) {
		t.Errorf("refused, but the folder is there: %v", found)
	}
	return to, found, err
}

func TestOut(t *testing.T) {
	to, found, err := out(t, archive(t,
		entry{"./", "", tar.TypeDir}, entry{"./notes.md", "hello", 0}, entry{"./a b/", "", tar.TypeDir},
		entry{"./a b/.gitignore", "x", 0}, entry{"deep/er/é.txt", "", 0}, entry{"deep/", "", tar.TypeDir}, entry{"HEAD", "x", 0},
		entry{"refs.md", "", 0}, entry{"console.log", "", 0}, entry{"git~", "", 0}, entry{"url", "", 0},
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"HEAD", "a b", "a b/.gitignore", "console.log", "deep", "deep/er", "deep/er/é.txt", "git~", "notes.md", "refs.md", "url"}
	if !slices.Equal(found, want) {
		t.Errorf("found %q, want %q", found, want)
	}
	if b, err := os.ReadFile(filepath.Join(to, "notes.md")); err != nil || string(b) != "hello" {
		t.Errorf("notes.md: %q, %v", b, err)
	}
	if runtime.GOOS == "windows" {
		if b, err := os.ReadFile(filepath.Join(to, "notes.md") + ":Zone.Identifier"); err != nil || !strings.Contains(string(b), "ZoneId=3") {
			t.Errorf("no Mark of the Web: %q, %v", b, err)
		}
	} else if i, err := os.Stat(filepath.Join(to, "notes.md")); err != nil || i.Mode().Perm()&0o111 != 0 {
		t.Errorf("a copied file can be run: %v, %v", i.Mode(), err)
	}
}

func TestOutRefused(t *testing.T) {
	refused := map[string][]entry{
		"a symbolic link":           {{"a", "", tar.TypeSymlink}},
		"a hard link":               {{"a", "", tar.TypeLink}},
		"a pipe":                    {{"a", "", tar.TypeFifo}},
		"a device":                  {{"a", "", tar.TypeChar}},
		"a file with no name":       {{"./", "", tar.TypeSymlink}},
		"a file twice":              {{"a", "1", 0}, {"a", "2", 0}},
		"a file under two cases":    {{"a", "1", 0}, {"A", "2", 0}},
		"a folder under two cases":  {{"a/b", "1", 0}, {"A/c", "2", 0}},
		"a file, then a folder":     {{"a", "1", 0}, {"a/b", "2", 0}},
		"a folder, then a file":     {{"a/b", "1", 0}, {"a", "2", 0}},
		"a bare repository":         {{"r/config", "", 0}, {"r/HEAD", "", 0}, {"r/objects/", "", tar.TypeDir}},
		"one given in another way":  {{"r/refs/heads/x", "", 0}, {"r/head", "", 0}},
		"one with commondir":        {{"HEAD", "", 0}, {"commondir", "", 0}},
		"too many bytes in a file":  {{"a", strings.Repeat("x", 1001), 0}},
		"too many bytes in all":     {{"a", strings.Repeat("x", 600), 0}, {"b", strings.Repeat("x", 600), 0}},
		"a good file, then a wrong": {{"a", "x", 0}, {"b/.git/config", "x", 0}},
		"a folder of git's":         {{".git/", "", tar.TypeDir}},
	}
	for name, entries := range refused {
		t.Run(name, func(t *testing.T) {
			_, _, err := out(t, archive(t, entries...))
			var r *Refused
			if !errors.As(err, &r) {
				t.Errorf("not refused: %v", err)
			}
		})
	}
	many := make([]entry, 21)
	for i := range many {
		many[i] = entry{"./", "", tar.TypeDir}
	}
	if _, _, err := out(t, archive(t, many...)); err == nil {
		t.Error("more entries than the limit are accepted")
	}
	deep := strings.Repeat("a/", 15)
	if _, _, err := out(t, archive(t, entry{"b/" + deep + "x", "", 0}, entry{"c/" + deep + "x", "", 0})); err == nil {
		t.Error("the folders that a path makes are not counted")
	}
	good := archive(t, entry{"a", strings.Repeat("x", 900), 0})
	for _, b := range [][]byte{good[:700], []byte("not an archive")} {
		if _, _, err := out(t, b); err == nil {
			t.Error("a broken archive is accepted")
		}
	}
}

// The name of an encrypted file is longer than the one the sandbox gave.
func TestOutSealedName(t *testing.T) {
	seal := func(w io.Writer) (io.WriteCloser, error) { return nopCloser{w}, nil }
	for size, fits := range map[int]bool{251: true, 252: false, 255: false} {
		dir, name := t.TempDir(), strings.Repeat("a", size)
		to := filepath.Join(dir, "to")
		err := Out(bytes.NewReader(archive(t, entry{"p/" + name, "x", 0})), filepath.Join(dir, "staging"), to, limits, seal)
		var r *Refused
		if fits && err != nil || !fits && !errors.As(err, &r) {
			t.Errorf("a name of %d bytes: %v", size, err)
		}
		if _, err := os.Stat(filepath.Join(to, "p", name+".age")); fits != (err == nil) {
			t.Errorf("a name of %d bytes, once copied: %v", size, err)
		}
	}
}

func TestOutExisting(t *testing.T) {
	b := archive(t, entry{"a", "new", 0})
	for _, there := range []string{"staging", "to"} {
		dir := t.TempDir()
		kept := filepath.Join(dir, there, "kept")
		if err := os.MkdirAll(kept, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := Out(bytes.NewReader(b), filepath.Join(dir, "staging"), filepath.Join(dir, "to"), limits, nil); err == nil {
			t.Errorf("%s was already there: accepted", there)
		}
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("%s was already there: changed: %v", there, err)
		}
	}
}

func TestNames(t *testing.T) {
	for _, name := range []string{
		"", "/a", "//a", "a//b", "../a", "a/../b", "a/./b", "..", "C:/a", `C:\a`, `a\b`, `\\server\x`, "a:b", "a?", "a*", `a"`, "a<", "a|",
		".git", ".GIT", ".Git", ".gıt", "a/.git/hooks/x", ".git.", ".git ", ".git::$INDEX_ALLOCATION", ".git:x", "git~1", "GIT~1", "GIT~12",
		"GI7D29~1", "a/GIT~1/config", ".g\u200cit", ".git\u200b", "\ufeff.git", "a.", "a ", "a/b./c", "a\x00", "a\n", "a\x1b[31m", "a\u202egnp.exe",
		"a\u00a0", "a\u2028", "a\xff", "CON", "con", "nul.txt", "NUL .txt", "aux.tar.gz", "com1", "COM¹.txt", "lpt9", "conin$",
		"x.lnk", "x.LNK", "x.url", "x.library-ms", "x.searchConnector-ms", "x.scf", "x.pif", "x.PIF", "x.appref-ms",
		"x.msc", "x.symlink", "x.website", "x.search-ms", "x.theme", "desktop.ini", "a/DESKTOP.INI", "DESKTO~1.INI",
		"x.{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
		strings.Repeat("a", 256), strings.Repeat("a/", 65) + "a", strings.Repeat(strings.Repeat("a", 200)+"/", 6) + "a",
	} {
		if names, err := parts(name); err == nil {
			t.Errorf("%q is accepted as %q", name, names)
		}
	}
	for name, want := range map[string]int{
		"a": 1, "./a": 1, "a/": 1, "a/b/c.txt": 3, ".": 0, "./": 0, ".github/workflows/x.yml": 3, ".gitignore": 1, "git": 1, "a.git": 1, "é/日本.txt": 2,
		"a b": 1, " a": 1, "common.txt": 1, "com10": 1, "null": 1, "x.lnk.txt": 1, "x.pif.txt": 1, "pif": 1, "x.mscx": 1, "backup~": 1, "a~b": 1, "...a": 1, "{a}.x": 1, strings.Repeat("a", 255): 1,
	} {
		if names, err := parts(name); err != nil || len(names) != want {
			t.Errorf("%q gives %q, %v", name, names, err)
		}
	}
}

func TestRefusedHidesNothing(t *testing.T) {
	_, _, err := out(t, archive(t, entry{"a\x1b]52;c;x\a\u202e", "", 0}))
	if err == nil || strings.ContainsFunc(err.Error(), hidden) {
		t.Errorf("the message can drive a terminal: %q", err)
	}
}

func FuzzOut(f *testing.F) {
	f.Add(archive(f, entry{"./a/b.txt", "hello", 0}, entry{"a/", "", tar.TypeDir}))
	f.Add(archive(f, entry{"../a", "x", 0}))
	f.Add(archive(f, entry{"a", "", tar.TypeSymlink}, entry{"a/b", "x", 0}))
	f.Add(archive(f, entry{strings.Repeat("long/", 30) + "é", "x", 0}))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, found, err := out(t, b)
		if err != nil {
			return
		}
		repos := folders{}
		for _, path := range found {
			names, err := parts(path)
			if err != nil {
				t.Errorf("%q was written: %v", path, err)
				continue
			}
			last := len(names) - 1
			if err := repos.add(fold(strings.Join(names[:last], "/")), fold(names[last])); err != nil {
				t.Errorf("%q was written: %v", path, err)
			}
		}
	})
}

func FuzzParts(f *testing.F) {
	for _, s := range []string{"./a/b", ".git", "GIT~1", "a\u200b", "CON.txt", "a/../b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		names, err := parts(path)
		if err != nil || len(names) == 0 {
			return
		}
		joined := strings.Join(names, "/")
		if !filepath.IsLocal(filepath.FromSlash(joined)) || strings.EqualFold(names[0], ".git") {
			t.Errorf("%q gives %q", path, joined)
		}
		if again, err := parts(joined); err != nil || !slices.Equal(again, names) {
			t.Errorf("%q gives %q, then %q, %v", path, names, again, err)
		}
	})
}
