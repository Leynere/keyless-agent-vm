package claudecode

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent"
)

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, text := range files {
		p = filepath.Join(dir, filepath.FromSlash(p))
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(text), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadSetup(t *testing.T) {
	s, err := ReadSetup(folder(t, map[string]string{
		"CLAUDE.md":          "mine",
		"skills/a/SKILL.md":  "skill",
		"hooks/start.sh":     "#!/bin/bash\n",
		"settings.json":      `{"env":{"A":"b"},"crossSessionInbound":"accept","isolatePeerMachines":false,"permissions":{"allow":["Bash"],"deny":["WebFetch","ListAgents"]}}`,
		"mcp.json":           `{"mcpServers":{"one":{"command":"x"}}}`,
		"agents/reviewer.md": "agent",
	}), []byte("generated"))
	if err != nil {
		t.Fatal(err)
	}
	if s.mode != "bypassPermissions" || s.servers != `{"one":{"command":"x"}}` {
		t.Errorf("%q, %q", s.mode, s.servers)
	}
	home, err := s.home()
	if err != nil {
		t.Fatal(err)
	}
	got, modes := map[string]string{}, map[string]int64{}
	for r := tar.NewReader(home); ; {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		b, bad := io.ReadAll(r)
		if err := errors.Join(err, bad); err != nil {
			t.Fatal(err)
		}
		got[h.Name], modes[h.Name] = string(b), h.Mode
	}
	want := map[string]string{
		".claude/CLAUDE.md": "generated\nmine", ".claude/skills/a/SKILL.md": "skill", ".claude/hooks/start.sh": "#!/bin/bash\n",
		".claude/agents/reviewer.md":       "agent",
		"work/.claude/settings.local.json": `{"crossSessionInbound":"refuse"}`,
		".claude/settings.json": `{"crossSessionInbound":"refuse","env":{"A":"b"},"isolatePeerMachines":true,` +
			`"permissions":{"allow":["Bash"],"defaultMode":"bypassPermissions","deny":["WebFetch","ListAgents","SendMessage"]},"skipDangerousModePermissionPrompt":true}`,
	}
	for p, text := range want {
		if got[p] != text {
			t.Errorf("%s: %q, want %q", p, got[p], text)
		}
	}
	if len(got) != len(want) || modes[".claude/hooks/start.sh"] != 0o755 || modes[".claude/CLAUDE.md"] != 0o644 {
		t.Errorf("%v, %v", got, modes)
	}
}

func TestReadSetupRefuses(t *testing.T) {
	for says, files := range map[string]map[string]string{
		"login":              {"skills/a/.Credentials.json": "{}"},
		"agent's login":      {"hooks/auth.json": "{}"},
		"not known":          {".claude.json": "{}"},
		"holds only":         {"projects/x.jsonl": ""},
		"too large":          {"skills/big": strings.Repeat("x", maxFile+1)},
		"defaultMode":        {"settings.json": `{"permissions":{"defaultMode":"x; id"}}`},
		"not an object":      {"settings.json": `{"permissions":[]}`},
		"settings.json: not": {"settings.json": `null`},
		"not a list":         {"settings.json": `{"permissions":{"deny":"x"}}`},
		"settings.json:":     {"settings.json": `{"a":1,"a":2}`},
		"no mcpServers":      {"mcp.json": `{}`},
		"mcp.json:":          {"mcp.json": `{"servers":{}}`},
	} {
		if _, err := ReadSetup(folder(t, files), nil); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
	}
	if _, err := ReadSetup(filepath.Join(t.TempDir(), "none"), nil); err == nil {
		t.Error("a folder that is not there is accepted")
	}
	dir := folder(t, map[string]string{"skills/a": ""})
	if err := os.Symlink(filepath.Join(dir, "skills", "a"), filepath.Join(dir, "skills", "b")); err != nil {
		t.Log("no link here:", err)
	} else if _, err := ReadSetup(dir, nil); err == nil {
		t.Error("a link is followed")
	}
	for mode, want := range map[string]string{`"plan"`: "plan", `"default"`: "default"} {
		s, err := ReadSetup(folder(t, map[string]string{"settings.json": `{"permissions":{"defaultMode":` + mode + `}}`}), nil)
		if err != nil || s.mode != want {
			t.Errorf("%s: %v", mode, err)
		}
	}
}

// vm runs the scripts on this machine, in a home folder and with commands of its own.
func vm(t *testing.T) (agent.Run, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the scripts run in Linux")
	}
	dir := t.TempDir()
	bin, home := filepath.Join(dir, "bin"), filepath.Join(dir, "home")
	for name, text := range map[string]string{
		"sudo":  "shift 5; cat > " + dir + "/root-$(echo \"$1\" | tr / _)", // of: install -D -m 644 /dev/stdin <path>
		"curl":  "echo \"$@\" >> " + dir + "/calls; while [ \"$1\" != -o ]; do shift; done; cp " + dir + "/program \"$2\"",
		"sleep": "echo \"$1\" >> " + dir + "/waits; [ \"$(wc -l < " + dir + "/waits)\" -lt 6 ] || kill $PPID",
	} {
		if err := errors.Join(os.MkdirAll(bin, 0o700), os.MkdirAll(home, 0o700)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/bash\n"+text+"\n"), 0o700); err != nil { //nolint:gosec // it is run
			t.Fatal(err)
		}
	}
	return func(ctx context.Context, in io.Reader, out io.Writer, command ...string) error {
		c := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // the scripts under test
		var said bytes.Buffer
		c.Stdin, c.Stdout, c.Stderr = in, out, &said
		c.Env = []string{"HOME=" + home, "TMUX_TMPDIR=" + dir, "PATH=" + home + "/.local/bin:" + bin + ":" + os.Getenv("PATH")}
		if err := c.Run(); err != nil {
			return errors.New(err.Error() + ": " + said.String())
		}
		return nil
	}, dir
}

func TestInstallScript(t *testing.T) {
	run, dir := vm(t)
	program := []byte("#!/bin/bash\necho \"$@\" >> " + dir + "/started; exit 3\n")
	digest := sha256.Sum256(program)
	sum := hex.EncodeToString(digest[:])
	s, err := ReadSetup("", []byte("rules"))
	if err != nil {
		t.Fatal(err)
	}
	do := func(sum string) error {
		home, err := s.home()
		if err != nil {
			t.Fatal(err)
		}
		return run.Script(t.Context(), home, install, "1.2.3", sum, sum, managed, `{"one":{"command":"x"}}`)
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil {
			t.Error(err)
		}
		return string(b)
	}
	if err := os.WriteFile(filepath.Join(dir, "program"), []byte("another"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := do(sum); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("a program that is not the pinned one: %v", err)
	}
	if left, _ := filepath.Glob(dir + "/home/.local/share/claude/versions/*"); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	if err := os.WriteFile(filepath.Join(dir, "program"), program, 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "home", ".claude.json")
	for i, before := range []string{`{"mcpServers":{"own":{}},"theme":"light","kept":1}`, "{broken"} {
		if err := os.WriteFile(state, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := do(sum); err != nil {
			t.Fatal(i, err)
		}
		var got struct {
			Completed bool `json:"hasCompletedOnboarding"`
			Seen      bool `json:"remoteDialogSeen"`
			Theme     string
			Kept      int
			Projects  map[string]struct {
				Trusted bool `json:"hasTrustDialogAccepted"`
			}
			Servers map[string]any `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(read("home/.claude.json")), &got, json.MatchCaseInsensitiveNames(true)); err != nil {
			t.Fatal(err)
		}
		if !got.Completed || !got.Seen || !got.Projects[dir+"/home/work"].Trusted || got.Servers["one"] == nil ||
			i == 0 && (got.Kept != 1 || got.Theme != "light" || got.Servers["own"] == nil) {
			t.Errorf("%d: %+v", i, got)
		}
	}
	if read("home/.claude.json.unreadable") != "{broken" || strings.TrimSpace(read("root-_etc_claude-code_managed-settings.json")) != strings.TrimSpace(managed) {
		t.Error("the state that could not be read is lost, or the managed settings are not there")
	}
	if n := strings.Count(read("calls"), "/1.2.3/linux-"); n != 2 {
		t.Errorf("downloaded %d times, want 2: the refused one, and one", n)
	}

	// It starts again each time it ends, more and more slowly.
	ctx, end := context.WithTimeout(t.Context(), 20*time.Second)
	defer end()
	_ = run.Script(ctx, nil, keep, "dev", "plan")
	if got := read("started"); got != strings.Repeat("remote-control --name dev --permission-mode plan --spawn same-dir\n", 6) {
		t.Errorf("started: %s", got)
	}
	if got := strings.Join(strings.Fields(read("waits")), " "); got != "5 10 20 40 60 60" {
		t.Errorf("waits: %s", got)
	}
}

func TestManagedSettings(t *testing.T) {
	var got struct {
		Permissions struct{ Deny []string }
		Env         map[string]string
	}
	if err := json.Unmarshal([]byte(managed), &got, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.Permissions.Deny, " ") != strings.Join(refusedTools, " ") || got.Env["DISABLE_UPDATES"] != "1" {
		t.Errorf("%+v", got)
	}
	for _, name := range []string{"DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "NONESSENTIAL"} { // each turns remote control off
		if strings.Contains(managed+install+keep, name) {
			t.Error(name)
		}
	}
}

// The sign-in in a real tmux, with a stand-in for Claude Code.
func TestSignInScripts(t *testing.T) {
	run, dir := vm(t)
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("needs tmux")
	}
	program := "#!/bin/bash\n[ \"$*\" = 'auth login --claudeai' ] || exit 9\n[ -e " + dir + "/quiet ] && exit\necho 'Open https://claude.ai/oauth/authorize?z-1'\nread -r code\necho \"$code\" > " + dir + "/code\n[ ! -e " + dir + "/stays ] || read -r code\n"
	if err := errors.Join(os.Remove(filepath.Join(dir, "bin", "sleep")), os.WriteFile(filepath.Join(dir, "bin", "claude"), []byte(program), 0o700)); err != nil { //nolint:gosec // it is run
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = run.Script(context.WithoutCancel(t.Context()), nil, "tmux kill-server") })
	often = 50 * time.Millisecond
	code := Code{Given: "given-$HOME-it-gives", Real: "real"}
	err := SignIn(t.Context(), run, code)
	if b, _ := os.ReadFile(filepath.Join(dir, "code")); err != nil || string(b) != "given-$HOME-it-gives#given\n" {
		t.Errorf("%v, code %q", err, b)
	}
	flag := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flag("stays") // it refuses the code, and asks for another one
	before := patience
	patience = time.Second * 3
	defer func() { patience = before }()
	if err := SignIn(t.Context(), run, code); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Errorf("a code that is refused: %v", err)
	}
	if run.Script(t.Context(), nil, "tmux has-session -t =sign-in") == nil {
		t.Error("its session goes on")
	}
	flag("quiet")
	if err := SignIn(t.Context(), run, code); err == nil || !strings.Contains(err.Error(), "without asking") {
		t.Errorf("no question: %v", err)
	}
}

// A VM that never answers does not hold the command, once it was interrupted.
func TestSignInHangs(t *testing.T) {
	before := tidying
	tidying = 20 * time.Millisecond
	defer func() { tidying = before }()
	ctx, end := context.WithCancel(t.Context())
	defer end()
	closed := false
	err := SignIn(ctx, func(ctx context.Context, _ io.Reader, _ io.Writer, command ...string) error {
		switch script := command[2]; script {
		case openSignIn:
			return nil
		case closeSignIn:
			closed = ctx.Err() == nil
		default:
			end()
		}
		<-ctx.Done()
		return ctx.Err()
	}, Code{})
	if !errors.Is(err, context.Canceled) || !closed {
		t.Errorf("%v, closed: %v", err, closed)
	}
}
