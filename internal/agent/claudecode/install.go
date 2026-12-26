package claudecode

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed" // the scripts
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/Leynere/keyless-agent-vm/internal/agent"
)

// Version is the one whose calls the proxy knows. Its checksums are those that Anthropic publishes for Linux.
const (
	Version  = "2.1.357"
	sumX64   = "13a0a73b1ffac5dd027d6ae91715fe2d23f5c64d6a48ddf70b7012f9ece5dc62"
	sumArm64 = "24c6673a7169401174a57bda888e38ed27fa0d8823b6214db9c90d907b285754"
)

var (
	//go:embed install.sh
	install string
	//go:embed keep.sh
	keep string
	//go:embed managed-settings.json
	managed string

	refusedTools = []string{"SendMessage", "ListAgents"} // of managed-settings.json
)

const (
	maxFile  = 4 << 20
	maxSetup = 32 << 20
)

// Setup is what a sandbox gets of its owner's own setup: a folder in the format of ~/.claude, read before anything is made.
type Setup struct {
	files   map[string][]byte // by their path in ~/.claude
	servers string            // the MCP servers, in JSON
	mode    string
}

// entries are those of the folder. Anything else is refused, rather than copied or left out in silence.
var entries = []string{"CLAUDE.md", "agents", "commands", "hooks", "mcp.json", "output-styles", "rules", "settings.json", "skills"}

// ReadSetup reads the folder, if there is one, and puts instructions above its CLAUDE.md.
func ReadSetup(folder string, instructions []byte) (*Setup, error) {
	s := &Setup{files: map[string][]byte{}, servers: "{}"}
	if folder != "" {
		if err := s.read(folder); err != nil {
			return nil, fmt.Errorf("agents.claude-code.config: %w", err)
		}
	}
	if own := s.files["CLAUDE.md"]; len(own) > 0 {
		instructions = slices.Concat(instructions, []byte("\n"), own)
	}
	s.files["CLAUDE.md"] = instructions
	if err := errors.Join(s.settings(), s.mcp()); err != nil {
		return nil, fmt.Errorf("agents.claude-code.config: %w", err)
	}
	return s, nil
}

func (s *Setup) read(folder string) error {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close() //nolint:errcheck // only read
	total := 0
	return fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		if first, _, _ := strings.Cut(p, "/"); !slices.Contains(entries, first) {
			return fmt.Errorf("%q is not known: the folder holds only %s", p, strings.Join(entries, ", "))
		}
		if name := strings.ToLower(d.Name()); name == ".credentials.json" || name == "auth.json" {
			return fmt.Errorf("%q is an agent's login: a sandbox never gets one", p)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%q is not an ordinary file", p)
		}
		f, err := root.Open(p)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		if total += len(b); len(b) > maxFile || total > maxSetup {
			return fmt.Errorf("%q: too large (4 MB for a file, 32 MB for the folder)", p)
		}
		s.files[p] = b
		return nil
	})
}

// settings adds to the owner's settings what must hold where Claude Code leaves the managed ones aside, for an organization's.
func (s *Setup) settings() error {
	all, permissions := map[string]any{}, map[string]any{}
	if b, ok := s.files["settings.json"]; ok {
		if err := json.Unmarshal(b, &all); err != nil {
			return fmt.Errorf("settings.json: %w", err)
		}
		if all == nil {
			return errors.New("settings.json: not an object")
		}
	}
	if p, ok := all["permissions"]; ok {
		if permissions, ok = p.(map[string]any); !ok {
			return errors.New("settings.json: permissions is not an object")
		}
	}
	var deny []any
	if d, ok := permissions["deny"]; ok {
		if deny, ok = d.([]any); !ok {
			return errors.New("settings.json: permissions.deny is not a list")
		}
	}
	for _, tool := range refusedTools {
		if !slices.Contains(deny, any(tool)) {
			deny = append(deny, tool)
		}
	}
	s.mode = "bypassPermissions"
	if m, ok := permissions["defaultMode"]; ok {
		s.mode, _ = m.(string)
	}
	if modes := []string{"acceptEdits", "auto", "bypassPermissions", "default", "dontAsk", "plan"}; !slices.Contains(modes, s.mode) {
		return fmt.Errorf("settings.json: permissions.defaultMode is none of %s", strings.Join(modes, ", "))
	}
	permissions["deny"], permissions["defaultMode"] = deny, s.mode
	all["permissions"], all["isolatePeerMachines"], all["crossSessionInbound"] = permissions, true, "refuse"
	all["skipDangerousModePermissionPrompt"] = true // the sandbox is what limits the agent
	b, err := json.Marshal(all, json.Deterministic(true))
	s.files["settings.json"] = b
	return err
}

// mcp takes the MCP servers out of the files: Claude Code keeps them among its own state.
func (s *Setup) mcp() error {
	b, ok := s.files["mcp.json"]
	if !ok {
		return nil
	}
	delete(s.files, "mcp.json")
	var file struct {
		Servers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal(b, &file, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("mcp.json: %w", err)
	}
	if file.Servers == nil {
		return errors.New("mcp.json holds no mcpServers")
	}
	b, err := json.Marshal(file.Servers, json.Deterministic(true))
	s.servers = string(b)
	return err
}

// home is the tar of what goes in the home folder.
func (s *Setup) home() (*bytes.Buffer, error) {
	files := map[string][]byte{"work/.claude/settings.local.json": []byte(`{"crossSessionInbound":"refuse"}`)}
	for p, b := range s.files {
		files[path.Join(".claude", p)] = b
	}
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for p, b := range files {
		h := &tar.Header{Name: p, Mode: 0o644, Size: int64(len(b)), Format: tar.FormatPAX}
		if bytes.HasPrefix(b, []byte("#!")) { // Windows has no such mode to copy
			h.Mode = 0o755
		}
		if err := w.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := w.Write(b); err != nil {
			return nil, err
		}
	}
	return &out, w.Close()
}

// Install installs Claude Code in a VM, with its owner's setup, and does not start it.
func (s *Setup) Install(ctx context.Context, run agent.Run) error {
	home, err := s.home()
	if err != nil {
		return err
	}
	if err := run.Script(ctx, home, install, Version, sumX64, sumArm64, strings.TrimSpace(managed), s.servers); err != nil {
		return fmt.Errorf("claude Code is not set up: %w", err)
	}
	return nil
}

// Start runs it under remote control, for the app, in its window.
func (s *Setup) Start(ctx context.Context, run agent.Run, name string) error {
	return run.Window(ctx, "claude-code", keep, name, s.mode)
}
