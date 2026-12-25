package transfer

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxName  = 255  // bytes of one name, what most file systems take
	maxPath  = 1024 // bytes of a whole path
	maxDepth = 64
)

var (
	// CON.txt is CON too. The digits of COM and LPT also come as superscripts.
	device = regexp.MustCompile(`^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(COM|LPT)[0-9¹²³]) *(\..*)?$`)
	// The second name Windows gives a file: GIT~1 is .git.
	short = regexp.MustCompile(`^[^.]{1,7}~[0-9]{1,6}(\.[^.]{0,3})?$`)
	// x.{CLSID}: Windows shows the folder or file as the object that the identifier names.
	object = regexp.MustCompile(`\.\{[^}]*\}$`)
	// Files that Windows acts on as soon as their folder is opened: they can send my login's hash to a server.
	// It holds every extension that has an icon handler in the registry of Windows 11 (shellex\IconHandler): a program that
	// reads the file to find its icon.
	opened = []string{
		".LNK", ".PIF", ".SYMLINK", ".URL", ".WEBSITE", ".APPREF-MS", ".MSC", ".LIBRARY-MS", ".SEARCHCONNECTOR-MS", ".SEARCH-MS",
		".SCF", ".THEME",
	}
)

// fold gives the spelling under which a file system that ignores case, Windows' or macOS's, knows a name.
func fold(name string) string { return strings.ToUpper(strings.ToLower(name)) }

// parts splits the path of an entry and refuses every one that is not a plain path under the folder it is copied to, on
// any system: what is refused does not depend on the machine the CLI runs on.
func parts(path string) ([]string, error) {
	if len(path) > maxPath {
		return nil, errors.New("its path is too long")
	}
	path = strings.TrimSuffix(path, "/")
	for strings.HasPrefix(path, "./") { // what tar writes before each name of the current folder
		path = path[2:]
	}
	if path == "." {
		return nil, nil
	}
	names := strings.Split(path, "/")
	if len(names) > maxDepth {
		return nil, errors.New("it is under too many folders")
	}
	for _, name := range names {
		if err := checkName(name); err != nil {
			return nil, err
		}
	}
	return names, nil
}

func checkName(name string) error {
	folded := fold(name)
	switch {
	case name == "" || name == "." || name == "..":
		return errors.New("its path leaves the folder it is copied to")
	case len(name) > maxName:
		return errors.New("its name is too long")
	case !utf8.ValidString(name):
		return errors.New("its name is not UTF-8")
	case strings.ContainsFunc(name, hidden):
		return errors.New("its name holds a character that does not show")
	case strings.ContainsAny(name, `\:*?"<>|`):
		return errors.New(`its name holds a character that Windows reads in its own way (\ : * ? " < > |)`)
	case strings.HasSuffix(name, ".") || strings.HasSuffix(name, " "):
		return errors.New("its name ends with a dot or a space, which Windows drops")
	case device.MatchString(folded):
		return errors.New("its name is the one of a device of Windows")
	case folded == ".GIT":
		return errors.New("git runs what a .git folder or file says: code comes out through a pull request")
	case short.MatchString(folded):
		return errors.New("its name is a short name of Windows, which can stand for another file")
	case folded == "DESKTOP.INI" || object.MatchString(folded) || slices.ContainsFunc(opened, func(end string) bool { return strings.HasSuffix(folded, end) }):
		return errors.New("such a file is acted on by Windows as soon as its folder is opened")
	}
	return nil
}

// hidden says whether a character can make a name look like another, or drive a terminal that shows it.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || unicode.IsSpace(r) && r != ' '
}

// folders remembers what each folder of a copy holds, to see the ones git would take for a repository.
type folders map[string]*struct{ head, rest bool }

// add notes an entry, given by its folder and its name, both folded. git takes a folder for a repository without .git
// (a bare one) when it holds HEAD with objects and refs, or with commondir, which says where they are.
func (f folders) add(folder, name string) error {
	if f[folder] == nil {
		f[folder] = &struct{ head, rest bool }{}
	}
	switch name {
	case "HEAD":
		f[folder].head = true
	case "OBJECTS", "REFS", "COMMONDIR":
		f[folder].rest = true
	}
	if f[folder].head && f[folder].rest {
		return errors.New("its folder is a git repository (HEAD with objects, refs or commondir), whose settings git runs")
	}
	return nil
}

// Refused is an entry of the archive that is not copied. The whole copy stops.
type Refused struct {
	Path string // as the sandbox wrote it: hostile
	Err  error
}

func (e *Refused) Error() string { return fmt.Sprintf("%+q is refused: %v", e.Path, e.Err) }

func (e *Refused) Unwrap() error { return e.Err }
