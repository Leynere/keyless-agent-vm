// Package config reads the CLI's files: a sandbox's config and the CLI's own settings. The JSON schemas in schema/ are
// the only definition of both; nothing is accepted that they do not name.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/Leynere/keyless-agent-vm/schema"
)

// maxSize is far above any real config, and keeps a wrong file from being read whole.
const maxSize = 1 << 20

// Sandbox is <name>.yaml in the configs folder.
type Sandbox struct {
	Version      int        `json:"version"`
	Name         string     `json:"name"`
	Runtime      string     `json:"runtime"`
	Resources    Resources  `json:"resources"`
	Agents       Agents     `json:"agents"`
	Instructions string     `json:"instructions"`
	Lifetime     Days       `json:"lifetime"`
	Network      Network    `json:"network"`
	Identities   Identities `json:"identities"`
}

// Resources is the size of the VM.
type Resources struct {
	CPUs   int    `json:"cpus"`
	Memory string `json:"memory"`
	Disk   string `json:"disk"`
}

// Agents holds one entry per agent to install; nil means not installed.
type Agents struct {
	ClaudeCode *ClaudeCode `json:"claude-code"`
}

// ClaudeCode is Claude Code's own entry.
type ClaudeCode struct {
	Config string `json:"config"`
}

// Network says what leaves the sandbox besides reads.
type Network struct {
	Mode       string  `json:"mode"`
	Unreadable string  `json:"unreadable"`
	Write      []Write `json:"write"`
}

// Write is a host that takes git's fetch, or any write if Any is set.
type Write struct {
	Host string `json:"host"`
	Any  bool   `json:"any"`
}

// Identities holds one entry per identity; nil means none.
type Identities struct {
	GitHub *GitHub `json:"github"`
}

// GitHub is the only identity that writes.
type GitHub struct {
	Account   string   `json:"account"`
	Repos     []string `json:"repos"`
	Upstreams []string `json:"upstreams"`
}

// Days is a duration written as "30d".
type Days time.Duration

// UnmarshalJSON reads "30d".
func (d *Days) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
	if err != nil || n <= 0 {
		return fmt.Errorf("%q is not a number of days", s)
	}
	*d = Days(time.Duration(n) * 24 * time.Hour)
	return nil
}

// Settings is settings.yaml in the configs folder.
type Settings struct {
	Version      int     `json:"version"`
	AgeRecipient string  `json:"ageRecipient"`
	ValuesList   string  `json:"valuesList"`
	Folders      Folders `json:"folders"`
}

// Folders are the one-way folders shared by my account and the CLI's.
type Folders struct {
	Configs    string `json:"configs"`
	Inbox      string `json:"inbox"`
	Handover   string `json:"handover"`
	Quarantine string `json:"quarantine"`
}

// planned are the identities the schema knows and this version cannot create yet.
var planned = []string{"cloudflare", "ovh", "kubernetes", "state"}

// ParseSandbox reads the config of the sandbox called name.
func ParseSandbox(r io.Reader, name string) (*Sandbox, error) {
	raw, err := parse(r, "sandbox.schema.json")
	if err != nil {
		return nil, err
	}
	// Refused rather than skipped: a sandbox without an identity its config asks for is not the one described.
	var asked struct {
		Identities map[string]json.RawMessage `json:"identities"`
	}
	if err := json.Unmarshal(raw, &asked); err != nil {
		return nil, err
	}
	for _, id := range planned {
		if _, ok := asked.Identities[id]; ok {
			return nil, fmt.Errorf("identities.%s: not supported yet", id)
		}
	}
	s := &Sandbox{Network: Network{Mode: "restricted", Unreadable: "refuse"}}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, err
	}
	if s.Name != name {
		return nil, fmt.Errorf("name: it is not %q: the file and the sandbox have the same name", name)
	}
	paths := map[string]string{"instructions": s.Instructions}
	if s.Agents.ClaudeCode != nil {
		paths["agents.claude-code.config"] = s.Agents.ClaudeCode.Config
	}
	for key, path := range paths {
		if path != "" {
			if err := fullPath(key, path); err != nil {
				return nil, err
			}
		}
	}
	hosts := map[string]bool{}
	for i, w := range s.Network.Write {
		if hosts[w.Host] {
			return nil, fmt.Errorf("network.write.%d: this host is given twice", i)
		}
		hosts[w.Host] = true
	}
	return s, nil
}

// ParseSettings reads the CLI's own settings.
func ParseSettings(r io.Reader) (*Settings, error) {
	raw, err := parse(r, "settings.schema.json")
	if err != nil {
		return nil, err
	}
	s := &Settings{}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, err
	}
	if err := fullPath("valuesList", s.ValuesList); err != nil {
		return nil, err
	}
	folders := []struct{ key, path string }{
		{"folders.configs", s.Folders.Configs},
		{"folders.inbox", s.Folders.Inbox},
		{"folders.handover", s.Folders.Handover},
		{"folders.quarantine", s.Folders.Quarantine},
	}
	for i, p := range folders {
		if err := fullPath(p.key, p.path); err != nil {
			return nil, err
		}
		// Each folder goes one way: one inside another would take both access rules.
		for _, q := range folders[:i] {
			if within(p.path, q.path) || within(q.path, p.path) {
				return nil, fmt.Errorf("%s and %s: one is the other, or is inside it", q.key, p.key)
			}
		}
	}
	// Anywhere else, it could be sent into a sandbox or changed by the CLI's account.
	if !within(s.ValuesList, s.Folders.Configs) || within(s.Folders.Configs, s.ValuesList) {
		return nil, errors.New("valuesList: it must be a file in folders.configs")
	}
	return s, nil
}

// fullPath refuses a path that is not a full one on this machine, and the forms of Windows that name a folder in another
// way (\\?\C:\x, "x." and "x " for x) or on another machine (\\server\x).
func fullPath(key, path string) error {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || strings.HasPrefix(volume, `\\`) {
		return fmt.Errorf("%s: a full path on this machine is needed", key)
	}
	// On Windows, C:\x::$INDEX_ALLOCATION is C:\x, and \??\C:\x too.
	if runtime.GOOS == "windows" && (len(volume) != 2 || strings.ContainsAny(path[2:], `:?*"<>|`)) {
		return fmt.Errorf("%s: a path written C:\\folder is needed, with no special character", key)
	}
	for part := range strings.SplitSeq(filepath.ToSlash(filepath.Clean(path)), "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("%s: a folder's name ends with a dot or a space", key)
		}
	}
	return nil
}

// within says whether path is dir or is inside it, whatever the case: Windows and macOS do not tell cases apart. It reads
// the text only: whoever uses the folders compares the real ones too, links followed (M2).
func within(path, dir string) bool {
	rel, err := filepath.Rel(strings.ToLower(filepath.Clean(dir)), strings.ToLower(filepath.Clean(path)))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// parse reads one YAML document, checks it against a schema and returns it as JSON.
func parse(r io.Reader, name string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSize {
		return nil, errors.New("the file is too large")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		if strings.Contains(err.Error(), "unknown anchor") {
			// The library's message holds the value.
			return nil, errors.New("a value starts with *, which YAML reads as an alias: put it in quotes")
		}
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one document in the file")
	}
	plain, err := value(doc.Content[0])
	if err != nil {
		return nil, err
	}
	// Through JSON, so that the schema and the structs see the same types.
	raw, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	schemas, err := compiled()
	if err != nil {
		return nil, err
	}
	if err := schemas[name].Validate(v); err != nil {
		return nil, readable(err)
	}
	return raw, nil
}

var (
	decimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	keyLike = regexp.MustCompile(`^[A-Za-z][A-Za-z-]{0,31}$`)
)

// keyName gives a key to show in an error, unless it does not look like one: it can be a secret pasted at the wrong place.
func keyName(k string) string {
	if keyLike.MatchString(k) {
		return k
	}
	return "a key that does not look like a name"
}

// value reads a YAML node at face value: what a config does is what its lines say. So no alias, no merge key, no key given
// twice, and no number that YAML reads as another one (010 is 8). Its errors never hold a value, which can be a secret.
func value(n *yaml.Node) (any, error) {
	if n.Anchor != "" || n.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("line %d: anchors (&) and aliases (*) are refused", n.Line)
	}
	switch n.Kind {
	case yaml.MappingNode:
		out := map[string]any{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
				return nil, fmt.Errorf("line %d: a key that is not a plain name", k.Line)
			}
			if _, ok := out[k.Value]; ok {
				return nil, fmt.Errorf("line %d: %s is given twice", k.Line, keyName(k.Value))
			}
			v, err := value(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[k.Value] = v
		}
		return out, nil
	case yaml.SequenceNode:
		out := []any{}
		for _, c := range n.Content {
			v, err := value(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	switch n.ShortTag() {
	case "!!str", "!!timestamp":
		return n.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		return strings.EqualFold(n.Value, "true"), nil
	case "!!int":
		if decimal.MatchString(n.Value) {
			return json.Number(n.Value), nil
		}
	}
	return nil, fmt.Errorf("line %d: neither text, a whole number, nor true or false", n.Line)
}

const base = "https://keyless-agent-vm.invalid/schema/"

// compiled holds the schemas, built once from the files in the binary: nothing is fetched.
var compiled = sync.OnceValues(func() (map[string]*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	err := fs.WalkDir(schema.Files, ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := schema.Files.ReadFile(path)
		if err != nil {
			return err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return c.AddResource(base+path, doc)
	})
	if err != nil {
		return nil, err
	}
	out := map[string]*jsonschema.Schema{}
	for _, name := range []string{"sandbox.schema.json", "settings.schema.json"} {
		if out[name], err = c.Compile(base + name); err != nil {
			return nil, err
		}
	}
	return out, nil
})

// readable turns a schema error into one line per problem, each naming where it is in the file.
func readable(err error) error {
	var v *jsonschema.ValidationError
	if !errors.As(err, &v) {
		return err
	}
	var lines []string
	var walk func(*jsonschema.OutputUnit)
	walk = func(u *jsonschema.OutputUnit) {
		if u.Error != nil && len(u.Errors) == 0 {
			at := strings.ReplaceAll(strings.TrimPrefix(u.InstanceLocation, "/"), "/", ".")
			if at == "" {
				at = "the file"
			}
			lines = append(lines, at+": "+problem(u.Error.Kind))
		}
		for i := range u.Errors {
			walk(&u.Errors[i])
		}
	}
	walk(v.DetailedOutput())
	slices.Sort(lines)
	return errors.New(strings.Join(slices.Compact(lines), "\n"))
}

// problem says which rule is broken. The library's own messages hold the value for some rules: it can be a secret, such as
// a private key pasted for the public one, so only those known to hold none are used.
func problem(k jsonschema.ErrorKind) string {
	switch k := k.(type) {
	case *kind.Pattern:
		return "does not match the pattern " + k.Want
	case *kind.Enum:
		return fmt.Sprintf("must be one of %v", k.Want)
	case *kind.Const:
		return fmt.Sprintf("must be %v", k.Want)
	case *kind.AdditionalProperties:
		var keys []string
		for _, p := range k.Properties {
			keys = append(keys, keyName(p))
		}
		slices.Sort(keys)
		return "unknown key: " + strings.Join(slices.Compact(keys), ", ")
	case *kind.Not:
		return "is refused: a repo is written without .git, and a sandbox is called neither settings (settings.yaml is the CLI's own) nor as a device of Windows (nul, con)"
	case *kind.Type, *kind.Required, *kind.MinProperties, *kind.MinItems, *kind.UniqueItems,
		*kind.MinLength, *kind.MaxLength:
		return k.LocalizedString(message.NewPrinter(language.English))
	}
	return "is refused by the rule " + strings.Join(k.KeywordPath(), "/")
}
