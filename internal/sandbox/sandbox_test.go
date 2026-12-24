package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/manifest"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
)

var errKilled = errors.New("the CLI was killed here")

// fake is a runtime whose VMs are folders of this machine. On Linux and macOS, their commands run for real there.
type fake struct {
	t       *testing.T
	root    string
	vms     map[string]runtime.State
	calls   []string
	fail    string // the call that fails, by its name
	budget  int    // calls left before the CLI is killed; negative for no limit
	archive []byte // on Windows, or to be hostile, what a tar answers
	failed  error  // and how it ends
}

func (f *fake) call(name string) error {
	f.calls = append(f.calls, name)
	if f.budget == 0 {
		return errKilled
	}
	f.budget--
	if f.fail == name {
		return fmt.Errorf("%s failed", name)
	}
	return nil
}

func (f *fake) Check(_ context.Context, c *config.Sandbox) error {
	if c.Resources.CPUs > 64 {
		return errors.New("too many processors")
	}
	return f.call("check")
}

func (f *fake) Create(_ context.Context, vm string, _ *config.Sandbox) error {
	if err := f.call("create"); err != nil {
		return err
	}
	f.vms[vm] = runtime.Running
	return os.MkdirAll(filepath.Join(f.root, vm), 0o700)
}

func (f *fake) Start(_ context.Context, vm string) error {
	if err := f.call("start"); err != nil {
		return err
	}
	f.vms[vm] = runtime.Running
	return nil
}

func (f *fake) Stop(_ context.Context, vm string) error {
	if err := f.call("stop"); err != nil {
		return err
	}
	f.vms[vm] = runtime.Stopped
	return nil
}

func (f *fake) Delete(_ context.Context, vm string) error {
	if err := f.call("delete"); err != nil {
		return err
	}
	delete(f.vms, vm)
	return nil
}

func (f *fake) States(context.Context) (map[string]runtime.State, error) {
	out := map[string]runtime.State{"not-mine": runtime.Running}
	for vm, s := range f.vms {
		out[vm] = s
	}
	return out, f.call("states")
}

func (f *fake) Audit(context.Context, string) error { return f.call("audit") }

func (f *fake) Terminal(context.Context, string, ...string) error { return f.call("terminal") }

func (f *fake) Run(ctx context.Context, vm string, in io.Reader, out io.Writer, command ...string) error {
	if err := f.call("run"); err != nil {
		return err
	}
	if f.vms[vm] != runtime.Running {
		return errors.New("the VM is not running")
	}
	script, args := command[2], command[min(4, len(command)):]
	if f.archive != nil && (script == send || script == transcripts) {
		_, err := out.Write(f.archive)
		return errors.Join(err, f.failed)
	}
	if goruntime.GOOS == "windows" {
		switch script {
		case unpushed:
			return nil // nothing: TestScripts reads the real answers
		case receive:
			b, err := io.ReadAll(in)
			return errors.Join(err, os.WriteFile(filepath.Join(f.root, vm, args[0]), b, 0o600))
		}
		_, err := out.Write(pack(f.t, "a.jsonl", tar.TypeReg))
		return err
	}
	c := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // the scripts of this package
	c.Stdin, c.Stdout, c.Stderr = in, out, f.t.Output()
	c.Env = append(os.Environ(), "HOME="+filepath.Join(f.root, vm), "GIT_CONFIG_NOSYSTEM=1", "GIT_CEILING_DIRECTORIES="+f.root)
	return c.Run()
}

func pack(t *testing.T, name string, kind byte) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	h := &tar.Header{Name: name, Typeflag: kind, Mode: 0o600}
	if kind == tar.TypeReg {
		h.Size = 5
	} else {
		h.Linkname = "/etc/passwd"
	}
	if err := w.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if kind == tar.TypeReg {
		_, _ = w.Write([]byte("hello"))
	}
	_ = w.Close()
	return b.Bytes()
}

type lab struct {
	*Manager
	*fake
	key    *age.HybridIdentity
	tokens map[string]bool
	warned []string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) string {
		if err := os.MkdirAll(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(root, name)
	}
	l := &lab{fake: &fake{t: t, root: at("vms"), vms: map[string]runtime.State{}, budget: -1}, tokens: map[string]bool{}}
	if l.key, err = age.GenerateHybridIdentity(); err != nil {
		t.Fatal(err)
	}
	s := &config.Settings{AgeRecipient: l.key.Recipient().String(), Folders: config.Folders{Configs: at("configs"), Inbox: at("inbox"), Handover: at("handover"), Quarantine: at("quarantine")}}
	s.ValuesList = filepath.Join(s.Folders.Configs, "values.txt")
	write(t, s.ValuesList, "x")
	l.Manager = &Manager{
		Settings: s, Dir: filepath.Join(root, "state"), Runtime: l.fake, Transcripts: []string{".claude/projects", "none"}, Warn: func(w string) { l.warned = append(l.warned, w) },
		Undo: map[string]func(context.Context, string) error{"token": func(_ context.Context, id string) error {
			if err := l.call("revoke"); err != nil {
				return err
			}
			delete(l.tokens, id)
			return nil
		}},
	}
	l.config(t, "dev", 2)
	return l
}

func (l *lab) config(t *testing.T, name string, cpus int) {
	write(t, filepath.Join(l.Settings.Folders.Configs, name+".yaml"), fmt.Sprintf("version: 1\nname: %s\nruntime: docker-sandboxes\nresources: {cpus: %d, memory: 2G, disk: 10G}\nagents: {claude-code: {}}\nlifetime: 30d\n", name, cpus))
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// home is the folder of the VM of dev.
func (l *lab) home(t *testing.T) string {
	t.Helper()
	f, err := manifest.Look(l.Dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(l.root, f.VM())
}

func (l *lab) token(t *testing.T, id string) {
	t.Helper()
	f, err := manifest.Open(l.Dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Add("token", id); err != nil {
		t.Fatal(err)
	}
	l.tokens[id] = true
}

func (l *lab) quarantine(t *testing.T) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(l.Settings.Folders.Quarantine, func(path string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			out = append(out, path)
		}
		return nil
	})
	return out
}

func TestCycle(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	if err := l.Manager.Create(ctx, "dev"); err == nil {
		t.Error("the same sandbox is made twice")
	}
	l.config(t, "second", 1)
	if err := l.Manager.Create(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(l.home(t), ".claude/projects/x/a.jsonl"), "hello")
	if err := errors.Join(l.Manager.Stop(ctx, "dev"), l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev"), l.Manager.Stop(ctx, "dev")); err != nil {
		t.Fatal(err)
	}
	if got, err := l.List(ctx); err != nil || len(got) != 2 || got[0].State != "stopped" || got[1].State != "running" || got[0].Left != nil {
		t.Errorf("%+v, %v", got, err)
	}
	l.token(t, "1")
	if err := l.Destroy(ctx, "dev", false); err != nil {
		t.Fatal(err)
	}
	if len(l.vms) != 1 || len(l.tokens) != 0 {
		t.Errorf("left: %v, %v", l.vms, l.tokens)
	}
	if err := l.Destroy(ctx, "dev", false); !errors.Is(err, manifest.ErrNone) {
		t.Errorf("%v", err)
	}
	files := l.quarantine(t)
	if len(files) != 1 || !strings.HasSuffix(files[0], ".jsonl.age") {
		t.Fatalf("collected: %v", files)
	}
	sealed, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer sealed.Close() //nolint:errcheck // only read
	r, err := age.Decrypt(sealed, l.key)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := io.ReadAll(r); err != nil || string(text) != "hello" {
		t.Errorf("%q, %v", text, err)
	}
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Errorf("its name cannot be used again: %v", err)
	}
}

func TestRefused(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	l.config(t, "large", 65)
	write(t, filepath.Join(l.Settings.Folders.Configs, "wrong.yaml"), "version: 2\n")
	for _, name := range []string{"large", "wrong", "none", "../configs/dev", "settings"} {
		if err := l.Manager.Create(ctx, name); err == nil {
			t.Errorf("%s is made", name)
		}
	}
	if len(l.vms) > 0 || slices.Contains(l.calls, "create") {
		t.Errorf("%v", l.calls)
	}
	if names, _ := manifest.Names(l.Dir); len(names) > 0 {
		t.Errorf("a refused config leaves %v", names)
	}
	key := l.Settings.AgeRecipient
	l.Settings.AgeRecipient = "age1pq1x"
	if err := l.Manager.Create(ctx, "dev"); err == nil || len(l.vms) > 0 {
		t.Errorf("a sandbox is made that destroy could not collect from: %v", err)
	}
	l.Settings.AgeRecipient = key
	l.fail = "audit"
	if err := l.Manager.Create(ctx, "dev"); err == nil {
		t.Error("a sandbox that fails its self-test is made")
	}
	for vm, s := range l.vms {
		if s != runtime.Stopped {
			t.Errorf("%s is %s after a failed self-test", vm, s)
		}
	}
	l.fail = ""
	if l.Manager.Start(ctx, "dev") == nil || l.Manager.Terminal(ctx, "dev") == nil {
		t.Error("a sandbox that was not made whole is used")
	}
	if got, err := l.List(ctx); err != nil || len(got) != 1 || len(got[0].Left) != 1 {
		t.Errorf("list does not show what is left: %+v, %v", got, err)
	}
	if err := l.Destroy(ctx, "dev", false); err != nil || len(l.vms) > 0 {
		t.Errorf("%v, %v", err, l.vms)
	}
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.fail = "audit"
	if err := l.Manager.Start(ctx, "dev"); err == nil || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
		t.Errorf("a failed self-test at start: %v, %v", err, l.vms)
	}
}

// Killed at any step, create and destroy leave nothing that destroy does not find.
func TestKilled(t *testing.T) {
	ctx := t.Context()
	for step := range 20 {
		l := newLab(t)
		l.budget = step
		err := l.Manager.Create(ctx, "dev")
		if err == nil {
			l.token(t, "1")
			err = l.Destroy(ctx, "dev", false)
		}
		if err == nil {
			if step < 8 {
				t.Errorf("only %d steps were tried", step)
			}
			return
		}
		l.budget = -1
		if _, err := l.List(ctx); err != nil {
			t.Errorf("step %d, list: %v", step, err)
		}
		if err := l.Destroy(ctx, "dev", false); err != nil && !errors.Is(err, manifest.ErrNone) {
			t.Errorf("step %d (%v): %v", step, l.calls, err)
		}
		if len(l.vms) > 0 || len(l.tokens) > 0 {
			t.Errorf("step %d (%v): left %v, %v", step, l.calls, l.vms, l.tokens)
		}
		if n := len(l.quarantine(t)); n > 1 {
			t.Errorf("step %d: collected %d times", step, n)
		}
	}
	t.Error("it never ends")
}

func TestDestroyKeeps(t *testing.T) {
	ctx := t.Context()
	made := func() *lab {
		l := newLab(t)
		if err := l.Manager.Create(ctx, "dev"); err != nil {
			t.Fatal(err)
		}
		l.token(t, "1")
		return l
	}
	for name, breaks := range map[string]func(*lab){
		"a transcript that is a link": func(l *lab) { l.archive = pack(t, "a", tar.TypeSymlink) },
		"an archive cut short":        func(l *lab) { l.archive = pack(t, "a", tar.TypeReg)[:514] },
		"a tar that fails at its end": func(l *lab) { l.archive, l.failed = pack(t, "a", tar.TypeReg), errors.New("exit status 2") },
		"an archive that goes on":     func(l *lab) { l.archive = append(pack(t, "a", tar.TypeReg), make([]byte, 2<<20)...) },
		"a VM that cannot be reached": func(l *lab) { l.fail = "run" },
		"a VM that is gone":           func(l *lab) { clear(l.vms) },
		"a runtime that says nothing": func(l *lab) { l.fail = "states" },
		"a quarantine that is a file": func(l *lab) { q := l.Settings.Folders.Quarantine; _ = os.Remove(q); write(t, q, "") },
		"an age key that is not one":  func(l *lab) { l.Settings.AgeRecipient = "age1pq1x" },
	} {
		l := made()
		vms := len(l.vms)
		breaks(l)
		if name == "a VM that is gone" {
			vms = 0
		}
		if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != vms || len(l.tokens) != 1 {
			t.Errorf("%s: %v, %v, %v", name, err, l.vms, l.tokens)
		}
		if name != "a quarantine that is a file" && len(l.quarantine(t)) > 0 {
			t.Errorf("%s: %v", name, l.quarantine(t))
		}
		if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) > 0 || len(l.tokens) > 0 || len(l.warned) != 1 {
			t.Errorf("%s, forced: %v, %v, %v", name, err, l.vms, l.warned)
		}
	}
	l := made()
	f, _ := manifest.Open(l.Dir, "dev")
	_ = f.Add("of a later version", "1")
	f.Close()
	if err := l.Destroy(ctx, "dev", true); err == nil || len(l.vms) != 1 {
		t.Errorf("a resource nobody can delete is forgotten: %v", err)
	}
	if err := l.Manager.Terminal(ctx, "dev"); err == nil {
		t.Error("a terminal opens in a sandbox half destroyed")
	}
	if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev")); err != nil {
		t.Errorf("start does not take it back: %v", err)
	}
	if f, err := manifest.Look(l.Dir, "dev"); err != nil || f.Collected {
		t.Errorf("the next destroy would not look at the new work: %v", err)
	}
}

func TestRebuild(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	before := l.home(t)
	l.config(t, "dev", 65)
	if err := l.Rebuild(ctx, "dev", true); err == nil || len(l.vms) != 1 || l.home(t) != before {
		t.Errorf("a sandbox is destroyed for a config that is refused: %v", err)
	}
	l.config(t, "dev", 3)
	if err := l.Rebuild(ctx, "dev", false); err != nil || len(l.vms) != 1 || l.home(t) == before {
		t.Errorf("%v, %v", err, l.vms)
	}
}

func TestListStrays(t *testing.T) {
	l := newLab(t)
	l.vms["kav-old-1"] = runtime.Running
	write(t, filepath.Join(l.Dir, "bad.json"), "{")
	got, err := l.List(t.Context())
	if err == nil || len(got) != 1 || got[0].VM != "kav-old-1" || got[0].Name != "" {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestCopies(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	inbox := l.Settings.Folders.Inbox
	name := "it's a $(touch x) file.txt"
	write(t, filepath.Join(inbox, name), "hello")
	if err := l.CopyIn(ctx, "dev", name); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(inbox, name)); err == nil {
		t.Error("the inbox keeps what was copied")
	}
	write(t, filepath.Join(inbox, "secret"), "a gh"+"p_"+strings.Repeat("a", 36))
	write(t, filepath.Join(inbox, "folder/x"), "x")
	write(t, filepath.Join(l.Settings.Folders.Handover, "token"), "x")
	for _, file := range []string{"secret", "folder", "folder/x", "none", "", ".", "..", "../handover/token", `..\handover\token`, l.Settings.ValuesList} {
		if err := l.CopyIn(ctx, "dev", file); err == nil {
			t.Errorf("%q is copied", file)
		}
	}
	if _, err := os.Lstat(filepath.Join(inbox, "secret")); err != nil {
		t.Error("a refused file is deleted")
	}
	to, err := l.CopyOut(ctx, "dev", "inbox/"+name)
	if err != nil {
		t.Fatal(err)
	}
	if files := l.quarantine(t); len(files) != 1 || filepath.Dir(files[0]) != to {
		t.Fatalf("%s: %v", to, files)
	} else if b, err := os.ReadFile(files[0]); err != nil || string(b) != "hello" {
		t.Errorf("%q, %v", b, err)
	}
	l.archive = pack(t, "../x", tar.TypeReg)
	if _, err := l.CopyOut(ctx, "dev", "x"); err == nil {
		t.Error("a path outside the quarantine is written")
	}
	l.archive = nil
	l.Settings.Folders.Quarantine = inbox
	if _, err := l.CopyOut(ctx, "dev", "inbox"); err == nil {
		t.Error("the quarantine can be the inbox")
	}
}

// The scripts, run for real.
func TestScripts(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("the scripts run in a Linux VM")
	}
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	home := l.home(t)
	vm := filepath.Base(home)
	in := func(script string) {
		t.Helper()
		if err := l.Run(ctx, vm, nil, t.Output(), "sh", "-c", "set -e; export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.com GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.com; "+script); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		err := l.unpushed(ctx, vm)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%v, not %q", err, want)
		}
	}
	check("")
	in(`git init -q --bare "$HOME/remote"; mkdir -p "$HOME/work/a b"; cd "$HOME/work/a b"; git clone -q "$HOME/remote" "it's one" 2>/dev/null; cd "it's one"; git commit -q --allow-empty -m x; git tag t`)
	const clone = `cd "$HOME/work/a b/it's one"; `
	check("./a b/it's one: commits not pushed")
	in(clone + "git push -q origin HEAD 2>/dev/null")
	check("")
	in(clone + "touch new")
	check("changes not committed")
	in(clone + "git add new; git stash -q")
	check("a stash")
	in(clone + "git stash drop -q; git checkout -q --detach; git commit -q --allow-empty -m y")
	check("commits not pushed")
	in(clone + "git checkout -q -; git checkout -q -b other; git commit -q --allow-empty -m z; git checkout -q -")
	check("commits not pushed")
	in(clone + "git push -q --all origin 2>/dev/null")
	check("")
	in(`git init -q "$HOME/work/empty"`)
	check("")
	in(`mkdir -p "$HOME/work/$(printf 'x\033[2Jy')"; cd "$HOME/work/x"*; git init -q; touch new`)
	if err := l.unpushed(ctx, vm); err == nil || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("%q", err)
	}
	in(`rm -rf "$HOME/work/x"*; mkdir "$HOME/work/broken"; echo gitdir: /none > "$HOME/work/broken/.git"`)
	check("./broken: cannot be read by git")

	in(`mkdir -p "$HOME/.claude/projects/p"; cd "$HOME/.claude/projects/p"; echo a > a.jsonl; echo b > -b.jsonl; ln -s /etc/passwd link; ln -s /etc dir`)
	f, err := manifest.Look(l.Dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.collect(ctx, f); err != nil {
		t.Fatal(err)
	}
	if files := l.quarantine(t); len(files) != 2 {
		t.Errorf("collected: %v", files)
	}
	for _, path := range []string{".claude/projects/p/link", "none", ".claude/projects/p"} {
		if _, err := l.CopyOut(ctx, "dev", path); err == nil {
			t.Errorf("%s is copied", path)
		}
	}
	if _, err := l.CopyOut(ctx, "dev", "-n"); err == nil {
		t.Error("a path is taken for an option")
	}
	in(`cd; mkdir -- -d; echo c > -d/c`)
	if _, err := l.CopyOut(ctx, "dev", "-d"); err != nil {
		t.Error(err)
	}
	// ~/work still holds a clone that git cannot read.
	if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 {
		t.Errorf("destroyed with unpushed work: %v", err)
	}
	if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) != 0 || len(l.warned) != 0 {
		t.Errorf("%v, %v", err, l.warned)
	}
}

func TestPlain(t *testing.T) {
	if got := plain("a \u00e9\n\x1b[2J\u202e\r\xff\u200b."); got != "a \u00e9\n?[2J????." {
		t.Errorf("%q", got)
	}
}
