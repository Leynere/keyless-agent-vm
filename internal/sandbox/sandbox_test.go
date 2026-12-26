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
	"time"

	"filippo.io/age"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/gate"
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
	hangs   bool   // commands never end by themselves
	hanging string // the call that never ends by itself
	boots   bool   // a create or a start that hangs has the VM run first
	said    string // what the look at the work answers, rather than the script
	onRun   func(script string)
	onStop  func()
	onAudit func()
	proxies map[string]bool // by VM, whether they run
	closed  bool            // by a forbidden value
	around  bool            // the VM's traffic goes around its proxy
	last    *config.Sandbox // the config of the last start
	log     string          // the file of the proxies' log, if any
	ends    error           // how a terminal does
	broken  error           // what an audit says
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

func (f *fake) Create(ctx context.Context, vm string, _ *config.Sandbox) error {
	if f.boots && f.hanging == "create" {
		f.vms[vm] = runtime.Running
	}
	if err := f.hang(ctx, "create"); err != nil {
		return err
	}
	if err := f.call("create"); err != nil {
		return err
	}
	f.vms[vm] = runtime.Running
	return os.MkdirAll(filepath.Join(f.root, vm), 0o700)
}

func (f *fake) Start(ctx context.Context, vm string) error {
	if f.boots && f.hanging == "start" {
		f.vms[vm] = runtime.Running
	}
	if err := f.hang(ctx, "start"); err != nil {
		return err
	}
	if err := f.call("start"); err != nil {
		return err
	}
	f.vms[vm] = runtime.Running
	return nil
}

func (f *fake) Stop(ctx context.Context, vm string) error {
	if err := errors.Join(ctx.Err(), f.hang(ctx, "stop")); err != nil {
		return err
	}
	if err := f.call("stop"); err != nil {
		return err
	}
	if f.vms[vm] == "" {
		return errors.New("no such VM")
	}
	f.vms[vm] = runtime.Stopped
	if f.onStop != nil {
		f.onStop()
	}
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

func (f *fake) Audit(ctx context.Context, _ string) error {
	if f.onAudit != nil {
		f.onAudit()
	}
	return errors.Join(f.hang(ctx, "audit"), f.call("audit"), f.broken)
}

// door is the proxies of the fake.
type door struct{ *fake }

func (d door) Make(vm, _ string) error {
	if _, ok := d.proxies[vm]; ok {
		return errors.New("made twice")
	}
	if err := d.call("proxy make"); err != nil {
		return err
	}
	d.proxies[vm] = false
	return nil
}

func (d door) Start(_ context.Context, vm string, c *config.Sandbox) error {
	if err := d.call("proxy start"); err != nil {
		return err
	}
	if _, ok := d.proxies[vm]; !ok {
		return errors.New("no such proxy")
	}
	if c != nil {
		d.last = c
	}
	d.proxies[vm] = true
	return nil
}

func (d door) Stop(ctx context.Context, vm string) error {
	if err := errors.Join(ctx.Err(), d.call("proxy stop")); err != nil {
		return err
	}
	if d.proxies[vm] && d.vms[vm] == runtime.Running && d.hanging != "stop" && d.fail != "stop" {
		d.t.Errorf("the proxy stops before the VM, so its log misses the end: %v", d.calls)
	}
	if _, ok := d.proxies[vm]; ok {
		d.proxies[vm] = false
	}
	return nil
}

func (d door) Up(_ context.Context, vm string) error {
	if !d.proxies[vm] {
		return errors.New("the proxy does not run")
	}
	if d.closed {
		return gate.ErrStopped
	}
	return nil
}

func (d door) Test(ctx context.Context, vm string, send func(url, header string) error) error {
	if err := errors.Join(d.call("proxy test"), d.Up(ctx, vm)); err != nil {
		return err
	}
	if d.around {
		return errors.New("the traffic goes around the proxy")
	}
	return send("https://test.invalid", "X-Test: 1")
}

func (d door) Resume(context.Context, string) error {
	d.closed = false
	return d.call("proxy resume")
}

func (d door) Logs(string) []string {
	if d.log == "" {
		return nil
	}
	return []string{d.log}
}

func (f *fake) hang(ctx context.Context, call string) error {
	if f.hanging != call {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fake) Terminal(context.Context, string, ...string) error {
	return errors.Join(f.call("terminal"), f.ends)
}

func (f *fake) Run(ctx context.Context, vm string, in io.Reader, out io.Writer, command ...string) error {
	if err := f.call("run"); err != nil {
		return err
	}
	if f.vms[vm] != runtime.Running {
		return errors.New("the VM is not running")
	}
	if f.hangs {
		<-ctx.Done()
		return ctx.Err()
	}
	if f.onRun != nil {
		f.onRun(command[2])
	}
	script, args := command[2], command[min(4, len(command)):]
	if script == probe {
		return nil // TestProbe reads what it sends
	}
	if f.said != "" && script == unpushed {
		_, err := io.WriteString(out, f.said)
		return err
	}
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
	if goruntime.GOOS != "linux" { // the tar of macOS lacks this option of the VM's: TestScripts covers it
		command = slices.Clone(command)
		command[2] = strings.Replace(script, " --hard-dereference", "", 1)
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
	l := &lab{fake: &fake{t: t, root: at("vms"), vms: map[string]runtime.State{}, proxies: map[string]bool{}, budget: -1}, tokens: map[string]bool{}}
	if l.key, err = age.GenerateHybridIdentity(); err != nil {
		t.Fatal(err)
	}
	s := &config.Settings{AgeRecipient: l.key.Recipient().String(), Folders: config.Folders{Configs: at("configs"), Inbox: at("inbox"), Handover: at("handover"), Quarantine: at("quarantine")}}
	s.ValuesList = filepath.Join(s.Folders.Configs, "values.txt")
	write(t, s.ValuesList, "x")
	l.Manager = &Manager{
		Settings: s, Dir: filepath.Join(root, "state"), Runtime: l.fake, Proxy: door{l.fake}, Transcripts: []string{".claude/projects", "none"}, Warn: func(w string) { l.warned = append(l.warned, w) },
		Undo: map[string]func(context.Context, string) error{"token": func(_ context.Context, id string) error {
			if err := l.call("revoke"); err != nil {
				return err
			}
			delete(l.tokens, id)
			return nil
		}, ProxyKind: func(_ context.Context, id string) error {
			if err := l.call("proxy delete"); err != nil {
				return err
			}
			if l.vms[id] == runtime.Running && l.hanging != "stop" { // but for a forced destroy of a VM that never stops
				t.Error("the proxy goes before the VM is stopped")
			}
			delete(l.proxies, id)
			return nil
		}, ClaudeKind: func(_ context.Context, id string) error {
			if l.vms[id] == runtime.Running && l.hanging != "stop" {
				t.Error("logged out while the VM runs")
			}
			if _, ok := l.proxies[id]; !ok && !slices.Contains(l.calls, "logout") {
				t.Error("logged out after the proxy's secrets are gone")
			}
			return l.call("logout")
		}},
	}
	l.Patience.Start, l.Patience.Check, l.Patience.Collect, l.Patience.Stop = time.Minute, time.Minute, time.Minute, time.Minute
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

func (l *lab) token(t *testing.T) {
	t.Helper()
	f, err := manifest.Open(l.Dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Add("token", "1"); err != nil {
		t.Fatal(err)
	}
	l.tokens["1"] = true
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
	l.token(t)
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
	if got, err := l.List(ctx); err != nil || len(got) != 1 || len(got[0].Left) != 3 {
		t.Errorf("list does not show what is left: %+v, %v", got, err)
	}
	if err := l.Destroy(ctx, "dev", false); err != nil || len(l.vms)+len(l.proxies) > 0 {
		t.Errorf("%v, %v, %v", err, l.vms, l.proxies)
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
	for step := range 60 {
		l := newLab(t)
		l.budget = step
		err := l.Manager.Create(ctx, "dev")
		if err == nil {
			l.token(t)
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
		if len(l.vms) > 0 || len(l.tokens) > 0 || len(l.proxies) > 0 {
			t.Errorf("step %d (%v): left %v, %v, %v", step, l.calls, l.vms, l.tokens, l.proxies)
		}
		if n := len(l.quarantine(t)); n > 2 { // once more if killed just after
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
		l.token(t)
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
		if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) > 0 || len(l.tokens) > 0 || len(l.warned) == 0 {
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
	if err := l.Manager.Create(t.Context(), "dev"); err != nil {
		t.Fatal(err)
	}
	l.fail = "states"
	if got, err := l.List(t.Context()); err == nil || len(got) != 1 || got[0].State != "unknown" {
		t.Errorf("a runtime that does not answer: %+v, %v", got, err)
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

// A VM that never answers does not keep itself alive.
func TestHangs(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.hangs = true
	l.Patience.Check, l.Patience.Collect = 20*time.Millisecond, 20*time.Millisecond
	if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 {
		t.Errorf("%v", err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := l.Destroy(stopped, "dev", true); err == nil || len(l.vms) != 1 {
		t.Errorf("a command that was interrupted goes on to delete: %v", err)
	}
	if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) != 0 {
		t.Errorf("%v", err)
	}
}

// Nor does one that never starts, or never stops.
func TestHangingRuntime(t *testing.T) {
	for _, call := range []string{"start", "audit", "stop"} {
		l, ctx := newLab(t), t.Context()
		if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Manager.Stop(ctx, "dev")); err != nil {
			t.Fatal(err)
		}
		l.hanging = call
		l.Patience.Start, l.Patience.Stop = 20*time.Millisecond, 20*time.Millisecond
		if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 {
			t.Errorf("%s hangs: %v", call, err)
		}
		if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) != 0 {
			t.Errorf("%s hangs, forced: %v", call, err)
		}
	}
}

// A start cut short once the VM runs does not leave it running: nobody has checked it.
func TestStartCutShort(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Manager.Stop(ctx, "dev")); err != nil {
		t.Fatal(err)
	}
	l.hanging, l.boots = "start", true
	l.Patience.Start = 20 * time.Millisecond
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	for name, cut := range map[string]func() error{
		"start":   func() error { return l.Manager.Start(short, "dev") },
		"destroy": func() error { return l.Destroy(ctx, "dev", false) },
	} {
		l.calls = nil
		if err := cut(); err == nil || !slices.Contains(l.calls, "stop") || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
			t.Errorf("%s: %v, %v, %v", name, err, l.calls, l.vms)
		}
	}
}

// Nor does one whose self-test cannot be written down, on a full disk for instance.
func TestStartNotRecorded(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Manager.Stop(ctx, "dev")); err != nil {
		t.Fatal(err)
	}
	vm, taken := filepath.Base(l.home(t)), filepath.Join(l.Dir, "dev.json.new")
	for name, start := range map[string]func() error{
		"start":   func() error { return l.Manager.Start(ctx, "dev") },
		"destroy": func() error { return l.Destroy(ctx, "dev", false) },
	} {
		l.calls = nil
		l.onAudit = func() { // a folder is where the manifest is written first
			if err := os.Mkdir(taken, 0o700); err != nil {
				t.Error(err)
			}
		}
		if err := start(); err == nil || !slices.Contains(l.calls, "audit") || l.vms[vm] != runtime.Stopped {
			t.Errorf("%s: %v, %v, %v", name, err, l.calls, l.vms)
		}
		l.onAudit = nil
		if err := os.Remove(taken); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev")); err != nil {
		t.Errorf("it does not start once there is room: %v", err)
	}
}

// Between what destroy looked at and the end of the VM, nothing happens in it unseen.
func TestCreateCutShort(t *testing.T) {
	for name, cut := range map[string]func(*lab) error{
		"interrupted": func(l *lab) error {
			l.hanging, l.boots = "create", true
			short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			return l.Manager.Create(short, "dev")
		},
		"not recorded": func(l *lab) error {
			l.onAudit = func() { write(t, filepath.Join(l.Dir, "dev.json.new", "x"), "") }
			return l.Manager.Create(t.Context(), "dev")
		},
	} {
		l := newLab(t)
		if err := cut(l); err == nil || !slices.Contains(l.calls, "stop") || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
			t.Errorf("%s: %v, %v, %v", name, err, l.calls, l.vms)
		}
		l = newLab(t)
		l.fail = "stop"
		if err := cut(l); err == nil || !strings.Contains(err.Error(), "may still run") {
			t.Errorf("%s, and it does not stop: %v", name, err)
		}
	}
	l := newLab(t)
	l.fail, l.vms["kav-x"] = "stop", "paused"
	if err := l.abandon(t.Context(), "kav-x"); err == nil || !strings.Contains(err.Error(), "may still run") {
		t.Errorf("a state that is not known passes for stopped: %v", err)
	}
	l = newLab(t)
	l.fail = "create"
	if err := l.Manager.Create(t.Context(), "dev"); err == nil || strings.Contains(err.Error(), "no such VM") {
		t.Errorf("a VM that was never made: %v", err)
	}
}

// A manifest that cannot be written, on a full disk for instance, does not keep a VM running.
func TestNotRecorded(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.token(t)
	l.fail = "revoke"
	if err := l.Destroy(ctx, "dev", false); err == nil {
		t.Fatal("a token that is not revoked is forgotten")
	}
	vm, taken := filepath.Base(l.home(t)), filepath.Join(l.Dir, "dev.json.new")
	l.vms[vm], l.fail = runtime.Running, "" // started again outside the CLI
	if err := os.Mkdir(taken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.Manager.Stop(ctx, "dev"); err == nil || !strings.Contains(err.Error(), "run stop dev again") || l.vms[vm] != runtime.Stopped {
		t.Errorf("stop: %v, %v", err, l.vms)
	}
	l.vms[vm] = runtime.Running
	if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 || len(l.tokens) != 1 {
		t.Errorf("destroyed without a trace: %v, %v, %v", err, l.vms, l.tokens)
	}
	l.fail = "delete"
	if err := l.Destroy(ctx, "dev", true); err == nil || l.vms[vm] != runtime.Stopped || len(l.tokens) != 0 {
		t.Errorf("forced, and the VM is not deleted: %v, %v, %v", err, l.vms, l.tokens)
	}
	l.fail, l.warned = "", nil
	if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) != 0 || len(l.warned) == 0 {
		t.Errorf("forced: %v, %v, %v", err, l.vms, l.warned)
	}
	if _, err := manifest.Look(l.Dir, "dev"); err == nil {
		t.Error("the manifest is left")
	}
	l = newLab(t)
	if err := errors.Join(l.Manager.Create(ctx, "dev"), os.Mkdir(filepath.Join(l.Dir, "dev.json.new"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 {
		t.Errorf("deleted, and nothing says that it began: %v, %v", err, l.vms)
	}
}

func TestWorkAfterDestroyBegan(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.token(t)
	l.fail = "revoke"
	if err := l.Destroy(ctx, "dev", false); err == nil {
		t.Fatal("a token that is not revoked is forgotten")
	}
	vm := filepath.Base(l.home(t))
	if l.vms[vm] != runtime.Stopped {
		t.Errorf("the VM is %s while its destroy waits", l.vms[vm])
	}
	checks := 0
	l.onRun = func(script string) {
		if script == unpushed {
			checks++
		}
	}
	l.vms[vm] = "paused" // it ran since, and nobody can look at it
	if err := l.Destroy(ctx, "dev", false); err == nil || !strings.Contains(err.Error(), "paused") || l.vms[vm] == "" {
		t.Errorf("deleted in a state that is not known: %v", err)
	}
	l.vms[vm] = runtime.Running // started again, by the runtime or by hand
	if err := l.Destroy(ctx, "dev", false); err == nil || checks == 0 {
		t.Errorf("a VM that ran since is not looked at again: %v", err)
	}
	checks, l.fail = 0, ""
	if err := l.Destroy(ctx, "dev", false); err != nil || checks != 0 || len(l.vms) > 0 {
		t.Errorf("%v, %d", err, checks)
	}
	// A forced destroy that collected nothing and did not end, then a stop: the next one looks at the VM.
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.token(t)
	l.archive, l.fail = pack(t, "a", tar.TypeSymlink), "revoke"
	if err := l.Destroy(ctx, "dev", true); err == nil {
		t.Fatal("a token that is not revoked is forgotten")
	}
	checks, l.fail, l.archive = 0, "", nil
	l.vms[filepath.Base(l.home(t))] = runtime.Stopped // by the CLI or by the runtime
	if err := l.Destroy(ctx, "dev", false); err != nil || checks == 0 {
		t.Errorf("deleted without a look: %v", err)
	}
	// One that ended its look but not its work, then a VM that ran again, a refusal, and a stop outside the CLI.
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.token(t)
	l.fail = "revoke"
	vm = filepath.Base(l.home(t))
	if err := l.Destroy(ctx, "dev", false); err == nil {
		t.Fatal("a token that is not revoked is forgotten")
	}
	l.vms[vm], l.archive, l.fail = runtime.Running, pack(t, "a", tar.TypeSymlink), ""
	if err := l.Destroy(ctx, "dev", false); err == nil {
		t.Fatal("transcripts that cannot be collected are given up")
	}
	checks, l.vms[vm], l.archive = 0, runtime.Stopped, nil
	if err := l.Destroy(ctx, "dev", false); err != nil || checks == 0 {
		t.Errorf("deleted without a look: %v", err)
	}
}

// A destroy that is refused leaves the VM as it found it.
func TestRefusedDestroyStopsAgain(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	vm := filepath.Base(l.home(t))
	l.archive = pack(t, "a", tar.TypeSymlink)
	if err := l.Destroy(ctx, "dev", false); err == nil || l.vms[vm] != runtime.Running {
		t.Errorf("the agents at work are stopped: %v, %v", err, l.vms)
	}
	if err := l.Manager.Stop(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	if err := l.Destroy(ctx, "dev", false); err == nil || !slices.Contains(l.calls, "start") || l.vms[vm] != runtime.Stopped {
		t.Errorf("refused: %v, %v", err, l.vms)
	}
	if f, err := manifest.Look(l.Dir, "dev"); err != nil || f.Checked {
		t.Errorf("whatever starts it again, it would not be checked first: %v", err)
	}
	l.calls = nil
	short, cancel := context.WithCancel(ctx)
	l.hangs = true
	time.AfterFunc(20*time.Millisecond, cancel)
	if err := l.Destroy(short, "dev", false); err == nil || !slices.Contains(l.calls, "run") || l.vms[vm] != runtime.Stopped {
		t.Errorf("interrupted: %v, %v, %v", err, l.calls, l.vms)
	}
}

// A forced destroy that could not collect, then could not delete the VM, leaves it stopped, shown and unused.
// The agents write until they are stopped: destroy looks again once they are.
func TestLastLook(t *testing.T) {
	for name, late := range map[string]func(*lab){
		"work":        func(l *lab) { l.said = "./new: changes not committed" },
		"transcripts": func(l *lab) { l.archive = pack(t, "a", tar.TypeSymlink) },
		"self-test":   func(l *lab) { l.fail = "audit" },
		"start":       func(l *lab) { l.fail = "start" },
	} {
		l, ctx := newLab(t), t.Context()
		if err := l.Manager.Create(ctx, "dev"); err != nil {
			t.Fatal(err)
		}
		vm := filepath.Base(l.home(t))
		write(t, filepath.Join(l.home(t), ".claude/projects/x/a.jsonl"), "hello")
		l.onStop = func() { late(l); l.onStop = nil }
		if err := l.Destroy(ctx, "dev", false); err == nil || !strings.Contains(err.Error(), "start dev to keep it") || l.vms[vm] != runtime.Stopped {
			t.Errorf("%s: %v, %v", name, err, l.vms)
		}
		if f, err := manifest.Look(l.Dir, "dev"); err != nil || f.Checked || f.Collected || f.Destroying {
			t.Errorf("%s: the marks of a destroy that is refused: %+v, %v", name, f, err)
		}
		if got := l.quarantine(t); len(got) != 1 {
			t.Errorf("%s: the first look's transcripts are lost: %v", name, got)
		}
		l.said, l.archive, l.fail, l.calls = "", nil, "", nil
		if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev"), l.Destroy(ctx, "dev", false)); err != nil || len(l.vms) != 0 {
			t.Errorf("%s: %v, %v", name, err, l.vms)
		}
		if got := l.quarantine(t); len(got) != 2 {
			t.Errorf("%s: the same transcripts are kept twice: %v", name, got)
		}
	}
	// With force, one look: a hostile VM is not started again.
	l, ctx := newLab(t), t.Context()
	l.said = "./new: changes not committed"
	if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Destroy(ctx, "dev", true)); err != nil || slices.Contains(l.calls, "start") || len(l.warned) != 0 {
		t.Errorf("%v, %v, %v", err, l.calls, l.warned)
	}
	// One that does not stop.
	l = newLab(t)
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.fail = "stop"
	if err := l.Destroy(ctx, "dev", false); err == nil || slices.Contains(l.calls, "start") || len(l.vms) != 1 {
		t.Errorf("%v, %v", err, l.calls)
	}
}

func TestForcedHalfWay(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.token(t)
	vm := filepath.Base(l.home(t))
	l.archive, l.fail = pack(t, "a", tar.TypeSymlink), "proxy delete"
	l.onRun = func(string) { l.calls = nil }
	if err := l.Destroy(ctx, "dev", true); err == nil || len(l.tokens) != 0 {
		t.Fatalf("%v, %v", err, l.tokens)
	}
	if stop, revoke := slices.Index(l.calls, "stop"), slices.Index(l.calls, "revoke"); stop < 0 || stop > revoke || l.vms[vm] != runtime.Stopped {
		t.Errorf("its token is revoked while it runs: %v, %v", l.calls, l.vms)
	}
	l.fail = ""
	for _, state := range []runtime.State{runtime.Stopped, runtime.Running} { // started again outside the CLI
		l.vms[vm] = state
		if got, err := l.List(ctx); err != nil || len(got) != 1 || len(got[0].Left) != 2 {
			t.Errorf("%s: list does not show what is left: %+v, %v", state, got, err)
		}
		if err := l.Manager.Terminal(ctx, "dev"); err == nil || !strings.Contains(err.Error(), "destroy") {
			t.Errorf("%s: a terminal opens in a sandbox half destroyed: %v", state, err)
		}
	}
	if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev")); err != nil {
		t.Errorf("start does not take it back: %v", err)
	}
	if got, err := l.List(ctx); err != nil || len(got) != 1 || got[0].Left != nil {
		t.Errorf("%+v, %v", got, err)
	}
	l.fail = "delete" // once its proxy is gone
	if err := l.Destroy(ctx, "dev", true); err == nil || len(l.proxies) != 0 {
		t.Fatalf("%v, %v", err, l.proxies)
	}
	l.fail = ""
	if err := l.Manager.Start(ctx, "dev"); err == nil || !strings.Contains(err.Error(), "too far") || l.vms[vm] != runtime.Stopped {
		t.Errorf("a sandbox starts without its proxy: %v, %v", err, l.vms)
	}
	if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) != 0 {
		t.Error(err)
	}
}

func (l *lab) running() (n int) {
	for _, up := range l.proxies {
		if up {
			n++
		}
	}
	return n
}

// The proxy runs before the VM does, and until it is stopped.
func TestProxyFollowsTheVM(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	order := func(first, then string) {
		t.Helper()
		if a, b := slices.Index(l.calls, first), slices.Index(l.calls, then); a < 0 || b < a {
			t.Errorf("not %s, then %s: %v", first, then, l.calls)
		}
		l.calls = nil
	}
	prepared := 0
	l.Prepare = func(_ context.Context, _ string, c *config.Sandbox) error {
		prepared++
		if c.Name != "dev" || l.calls[len(l.calls)-1] != "audit" {
			t.Errorf("not prepared right after the audit, or from another config: %v", l.calls)
		}
		return l.call("prepare")
	}
	if err := l.Manager.Create(ctx, "dev"); err != nil || l.running() != 1 {
		t.Fatal(err, l.proxies)
	}
	order("proxy start", "create")
	if err := l.Manager.Stop(ctx, "dev"); err != nil || l.running() != 0 {
		t.Fatal(err, l.proxies)
	}
	order("stop", "proxy stop")
	l.config(t, "second", 1)
	l.fail = "create"
	if err := l.Manager.Create(ctx, "second"); err == nil || l.running() != 0 {
		t.Errorf("a create that fails leaves a proxy running: %v, %v", err, l.proxies)
	}
	l.fail = ""
	if err := l.Destroy(ctx, "second", false); err != nil {
		t.Fatal(err)
	}
	l.calls = nil
	l.config(t, "dev", 3)
	if err := l.Manager.Start(ctx, "dev"); err != nil || l.running() != 1 || l.last.Resources.CPUs != 3 {
		t.Fatal(err, l.proxies, l.last)
	}
	order("proxy start", "start")
	for _, fail := range []string{"proxy start", "prepare", "proxy test"} {
		l.fail = fail
		if err := l.Manager.Start(ctx, "dev"); err == nil || l.running() != 0 || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
			t.Errorf("%s fails: %v, %v, %v", fail, err, l.proxies, l.vms)
		}
		l.fail = ""
		if l.Manager.Terminal(ctx, "dev") == nil {
			t.Errorf("%s failed, and a terminal opens", fail)
		}
	}
	l.around = true
	if err := l.Manager.Start(ctx, "dev"); err == nil || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
		t.Errorf("its traffic goes around the proxy: %v", err)
	}
	l.around = false
	if err := l.Manager.Start(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.proxies[filepath.Base(l.home(t))] = false // killed
	if err := l.Manager.Terminal(ctx, "dev"); err == nil {
		t.Error("a terminal opens without the proxy")
	}
	before := prepared
	if err := errors.Join(os.Remove(filepath.Join(l.Settings.Folders.Configs, "dev.yaml")), l.Destroy(ctx, "dev", false)); err != nil || len(l.proxies) != 0 {
		t.Errorf("without its config: %v, %v", err, l.proxies)
	}
	if prepared != before {
		t.Error("destroy prepares the VM as if it were used again")
	}
}

func TestClosedByAForbiddenValue(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.closed = true
	l.Prepare = func(context.Context, string, *config.Sandbox) error { return errors.New("no download") }
	l.Agents = func(context.Context, string, *config.Sandbox) error { return l.call("agents") }
	if err := errors.Join(l.Manager.Terminal(ctx, "dev"), l.Manager.Stop(ctx, "dev"), l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev")); err != nil {
		t.Errorf("its owner cannot look inside: %v", err)
	}
	if len(l.warned) != 1 || !strings.Contains(l.warned[0], "resume") || !strings.Contains(l.warned[0], "no download") {
		t.Errorf("start does not say it: %q", l.warned)
	}
	if slices.Contains(l.calls, "agents") {
		t.Error("agents start, and can reach nothing")
	}
	l.around = true
	if err := l.Resume(ctx, "dev"); err == nil || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
		t.Errorf("its traffic goes around the proxy once it is open: %v", err)
	}
	l.around = false
	if err := l.Manager.Start(ctx, "dev"); err == nil || l.vms[filepath.Base(l.home(t))] != runtime.Stopped {
		t.Errorf("a VM that is not set up, with a proxy that is open: %v", err)
	}
	l.Prepare = nil
	if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Resume(ctx, "dev"), l.Manager.Terminal(ctx, "dev")); err != nil || l.closed {
		t.Error(err)
	}
}

// Only the end of what runs in the terminal is its own: main says the others.
func TestTerminalEnds(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	failed := exec.CommandContext(ctx, self, "-no-such-flag").Run() //nolint:gosec // this test itself
	l.ends = failed
	var ended Exit
	if err := l.Manager.Terminal(ctx, "dev"); !errors.As(err, &ended) || ended != 2 {
		t.Errorf("%v", err)
	}
	l.ends, l.broken = nil, failed
	if err := l.Manager.Terminal(ctx, "dev"); err == nil || errors.As(err, &ended) {
		t.Errorf("a failure of the self-test passes for the terminal's: %v", err)
	}
}

// A sandbox that is started after its login was ended can get another one, to end too.
func TestAnotherLogin(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.archive, l.fail = pack(t, "a.jsonl", tar.TypeReg), "proxy delete"
	if err := l.Destroy(ctx, "dev", false); err == nil || !slices.Contains(l.calls, "logout") {
		t.Fatalf("%v, %v", err, l.calls)
	}
	l.fail, l.calls = "", nil
	if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Destroy(ctx, "dev", false)); err != nil || !slices.Contains(l.calls, "logout") {
		t.Errorf("%v, %v", err, l.calls)
	}
}

// A login that nothing revokes keeps the sandbox, until it is forced.
func TestLogoutFails(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Manager.Start(ctx, "dev")); err != nil {
		t.Fatal(err)
	}
	l.fail = "logout"
	if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 || len(l.proxies) != 1 {
		t.Errorf("%v, %v, %v", err, l.vms, l.proxies)
	}
	if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms)+len(l.proxies) != 0 || len(l.warned) != 1 || !strings.Contains(l.warned[0], "claude.ai") {
		t.Errorf("%v, %v, %q", err, l.vms, l.warned)
	}
	l.fail, l.calls = "", nil
	l.config(t, "dev", 2)
	if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Destroy(ctx, "dev", false)); err != nil || !slices.Contains(l.calls, "logout") {
		t.Errorf("%v, %v", err, l.calls)
	}
}

// The agents start last, only in a VM that passed its self-test, and not once a forbidden value closed it.
func TestAgentsStart(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	l.Agents = func(_ context.Context, vm string, c *config.Sandbox) error {
		if c.Name != "dev" || l.vms[vm] != runtime.Running || !slices.Contains(l.calls, "proxy test") {
			t.Errorf("too early: %v", l.calls)
		}
		return l.call("agents")
	}
	refused := errors.New("not this one")
	l.Accept = func(*config.Sandbox) error { return refused }
	if err := l.Manager.Create(ctx, "dev"); !errors.Is(err, refused) || len(l.vms)+len(l.proxies) != 0 {
		t.Errorf("%v, %v", err, l.vms)
	}
	l.Accept = nil
	l.fail = "agents"
	if err := l.Manager.Create(ctx, "dev"); err == nil || !strings.Contains(err.Error(), "start dev") || l.running() != 1 {
		t.Errorf("%v, %v", err, l.vms)
	}
	l.fail, l.calls = "", nil
	if err := l.Manager.Start(ctx, "dev"); err != nil || !slices.Contains(l.calls, "agents") {
		t.Errorf("%v, %v", err, l.calls)
	}
	l.fail, l.calls = "proxy test", nil
	if err := l.Manager.Start(ctx, "dev"); err == nil || slices.Contains(l.calls, "agents") {
		t.Errorf("agents in a VM that failed its self-test: %v, %v", err, l.calls)
	}
}

func TestLogIsKept(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.archive = pack(t, "a.jsonl", tar.TypeReg)
	l.log = filepath.Join(l.root, "none.log")
	if err := l.Destroy(ctx, "dev", false); err == nil || len(l.vms) != 1 {
		t.Errorf("deleted, and its log was not collected: %v", err)
	}
	write(t, l.log, "a line")
	if err := l.Destroy(ctx, "dev", false); err != nil {
		t.Fatal(err)
	}
	var found int
	for _, path := range l.quarantine(t) {
		if !strings.HasSuffix(path, "none.log.age") {
			continue
		}
		found++
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r, err := age.Decrypt(f, l.key)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(r); err != nil || string(b) != "a line" {
			t.Errorf("%q, %v", b, err)
		}
		_ = f.Close()
	}
	if found != 1 {
		t.Errorf("%d logs: %q", found, l.quarantine(t))
	}

	// With force too, whatever the VM does.
	l.log = ""
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	l.log, l.fail = filepath.Join(l.root, "none.log"), "run"
	if err := l.Destroy(ctx, "dev", true); err != nil || len(l.vms) != 0 {
		t.Fatal(err)
	}
	logs := slices.DeleteFunc(l.quarantine(t), func(p string) bool { return !strings.HasSuffix(p, "none.log.age") })
	if len(logs) != 2 {
		t.Errorf("%d logs, want 2: %q", len(logs), logs)
	}
}

// A start that was killed leaves a VM that nobody has checked.
func TestUnchecked(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := errors.Join(l.Manager.Create(ctx, "dev"), l.Manager.Stop(ctx, "dev")); err != nil {
		t.Fatal(err)
	}
	l.budget = 2 // check, start
	if err := l.Manager.Start(ctx, "dev"); !errors.Is(err, errKilled) {
		t.Fatal(err)
	}
	l.budget = -1
	l.vms[filepath.Base(l.home(t))] = runtime.Running
	for range 2 { // killed at start, then stopped and started outside the CLI
		if l.Manager.Terminal(ctx, "dev") == nil {
			t.Error("it is used all the same")
		}
		if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Manager.Stop(ctx, "dev")); err != nil {
			t.Fatal(err)
		}
		l.vms[filepath.Base(l.home(t))] = runtime.Running
	}
	if _, err := l.CopyOut(ctx, "dev", "x"); err == nil || l.Manager.Terminal(ctx, "dev") == nil {
		t.Error("it is used all the same")
	}
	if err := errors.Join(l.Manager.Start(ctx, "dev"), l.Manager.Terminal(ctx, "dev")); err != nil {
		t.Error(err)
	}
}

// One that was restarted outside the CLI is looked at again before it is used.
func TestRestarted(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	vm := filepath.Base(l.home(t))
	write(t, filepath.Join(l.Settings.Folders.Inbox, "a"), "x")
	uses := map[string]func(context.Context) error{
		"terminal": func(ctx context.Context) error { return l.Manager.Terminal(ctx, "dev") },
		"copy in":  func(ctx context.Context) error { return l.CopyIn(ctx, "dev", "a") },
		"copy out": func(ctx context.Context) error { _, err := l.CopyOut(ctx, "dev", "x"); return err },
	}
	for name, use := range uses {
		refused := func(why string, ctx context.Context) {
			t.Helper()
			l.calls = nil
			if err := use(ctx); err == nil || slices.Contains(l.calls, "terminal") || slices.Contains(l.calls, "run") {
				t.Errorf("%s, %s: %v, %v", name, why, err, l.calls)
			}
		}
		l.vms[vm] = runtime.Stopped
		refused("stopped by the runtime", ctx)
		l.vms[vm], l.fail = runtime.Running, "states"
		refused("a state that is not known", ctx)
		l.fail, l.hanging = "", "audit"
		short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		refused("interrupted", short)
		cancel()
		if l.vms[vm] != runtime.Running {
			t.Errorf("%s: an interrupted command stops the agents at work", name)
		}
		l.fail, l.hanging = "audit", ""
		refused("no more as it was made", ctx)
		if l.vms[vm] != runtime.Stopped {
			t.Errorf("%s: a VM that failed its self-test runs", name)
		}
		l.vms[vm], l.fail = runtime.Running, ""
		refused("started again outside the CLI after it failed", ctx)
		if err := l.Manager.Start(ctx, "dev"); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Manager.Terminal(ctx, "dev"); err != nil {
		t.Error(err)
	}
}

func TestCapped(t *testing.T) {
	var c capped
	n, err := io.Copy(&c, io.LimitReader(endless{}, 1<<20))
	if err != nil || n != 1<<20 || c.String() != strings.Repeat("a", 16<<10) {
		t.Errorf("%d bytes read, %d kept: %v", n, len(c.String()), err)
	}
}

type endless struct{}

func (endless) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'a'
	}
	return len(b), nil
}

func TestSweep(t *testing.T) {
	l, ctx := newLab(t), t.Context()
	if err := l.Manager.Create(ctx, "dev"); err != nil {
		t.Fatal(err)
	}
	f, err := manifest.Look(l.Dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	q := l.Settings.Folders.Quarantine
	write(t, filepath.Join(q, "dev-"+f.ID+"-cp-1.part", "a"), "x")
	write(t, filepath.Join(q, "dev-"+f.ID+"-cp-1", "b"), "x")
	write(t, filepath.Join(q, "dev-0-cp-1.part", "c"), "x") // of another sandbox
	if err := l.Destroy(ctx, "dev", true); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, path := range l.quarantine(t) {
		left = append(left, filepath.Base(path))
	}
	if !slices.Contains(left, "b") || !slices.Contains(left, "c") || slices.Contains(left, "a") {
		t.Errorf("%v", left)
	}
}

// The scripts, run for real.
func TestScripts(t *testing.T) {
	if goruntime.GOOS != "linux" {
		t.Skip("the scripts run in a Linux VM, with its GNU tools")
	}
	t.Setenv("LC_ALL", "C.UTF-8") // as in a VM: names and messages in Latin-1 are not valid there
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
	in(clone + "git config status.showUntrackedFiles no; touch new")
	check("changes not committed")
	in(clone + "rm new; git tag -a -m x fetched HEAD; git push -q --tags origin 2>/dev/null")
	check("")
	in(clone + "git checkout -q --detach; git commit -q --allow-empty -m w; git tag mine; git checkout -q -")
	check("commits not pushed")
	in(clone + "git tag -d mine >/dev/null; git checkout -q other; git commit -q --allow-empty -m v; git checkout -q -; echo 0123 > .git/refs/heads/broken")
	check("cannot be read by git")
	in(clone + "rm .git/refs/heads/broken; git push -q --all origin 2>/dev/null")
	check("")
	// Tags that the remote has outside its branches are not work of here.
	in(`git clone -q "$HOME/remote" "$HOME/other"; cd "$HOME/other"; git checkout -q --detach; git commit -q --allow-empty -m r; git tag release; git push -q --tags origin 2>/dev/null; ` + clone + "git fetch -q --tags")
	check("")
	in(`git clone -q --bare "$HOME/remote" "$HOME/work/bare"`)
	check("")
	in(`cd "$HOME/work/bare"; git update-ref refs/heads/plumbing $(git commit-tree -m p HEAD^{tree})`)
	check("./bare: commits not pushed")
	in(`rm -rf "$HOME/work/bare"`)
	check("")
	// Ordinary clones with no work of here: a false alarm teaches to use --force.
	in(`cd "$HOME/other"; git checkout -q --detach; git commit -q --allow-empty -m pr; git push -q origin HEAD:refs/pull/1/head 2>/dev/null
cd "$HOME/work"; git clone -q --depth 1 --branch release "file://$HOME/remote" shallow 2>/dev/null
git clone -q "$HOME/remote" pr 2>/dev/null; cd pr; git fetch -q origin pull/1/head:pr1; git checkout -q pr1; git checkout -q --detach release; git checkout -q -`)
	check("")
	in(`cd "$HOME/other"; git checkout -q --detach origin/HEAD 2>/dev/null || git checkout -q --detach; git commit -q --allow-empty -m next; git push -q origin HEAD:refs/heads/moved 2>/dev/null
cd "$HOME/work"; git clone -q --depth 1 --branch moved "file://$HOME/remote" moves 2>/dev/null
cd "$HOME/other"; git commit -q --allow-empty -m next2; git push -q origin HEAD:refs/heads/moved 2>/dev/null; cd "$HOME/work/moves"; git fetch -q --depth 1`)
	check("")
	in(`cd "$HOME/work/pr"; mkdir testdata; git init -q --bare testdata/r.git; echo x > testdata/r.git/objects/keep; echo x > testdata/r.git/refs/keep; git add testdata; git commit -q -m fixture; git push -q origin HEAD:refs/heads/fixture 2>/dev/null; git fetch -q`)
	check("")
	in(`mkdir "$HOME/work/tree"; cd "$HOME/work/tree"; git clone -q --bare "$HOME/remote" .bare; echo "gitdir: ./.bare" > .git; git config remote.origin.fetch "+refs/heads/*:refs/remotes/origin/*"; git fetch -q; git worktree add -q one moved 2>/dev/null`)
	check("")
	in(`cd "$HOME/work/tree/one"; git commit -q --allow-empty -m mine`)
	check("./tree/one: commits not pushed")
	in(`cd "$HOME/work/tree/one"; git reset -q --hard HEAD~1; touch new; git add new; git stash -q`)
	check("a stash")
	in(`rm -rf "$HOME/work/tree"`)
	// Work of here, in the same clones.
	for _, work := range []string{"git commit -q --allow-empty -m x", "git commit -q --allow-empty --amend -m x", "git cherry-pick --allow-empty pr1 >/dev/null", "git revert --no-edit HEAD >/dev/null 2>&1 || git commit -q --allow-empty -m x"} {
		in(`cd "$HOME/work"; rm -rf again; git clone -q "$HOME/remote" again 2>/dev/null; cd again; git fetch -q origin pull/1/head:pr1; git checkout -q -b mine; git commit -q --allow-empty -m base; git push -q origin HEAD:refs/heads/again --force 2>/dev/null; git fetch -q; ` + work)
		check("./again: commits not pushed")
	}
	in(`rm -rf "$HOME/work/again/.git/logs"`)
	check("./again: commits not pushed")
	// Changes that git status is told to hide, then a flag with no change, and a file that is not there.
	for _, flag := range []string{"skip-worktree", "assume-unchanged"} {
		in(`cd "$HOME/work"; rm -rf again; git clone -q "$HOME/remote" again 2>/dev/null; cd again; mkdir -p in out; echo a > "in/it's f"; echo a > out/f; git add .; git commit -q -m files; git push -q -f origin HEAD:refs/heads/files 2>/dev/null; git fetch -q; git update-index --` + flag + ` "in/it's f" out/f`)
		check("")
		in(`cd "$HOME/work/again"; echo b > "in/it's f"`)
		check("./again: changes not committed that git status hides")
		in(`cd "$HOME/work/again"; echo a > "in/it's f"; touch -d 2001-01-01 "in/it's f"; rm out/f`)
		check("")
	}
	in(`cd "$HOME/work/again"; git update-index --no-assume-unchanged "in/it's f" out/f; git checkout -q .; git sparse-checkout set in 2>/dev/null; [ ! -e out ]; git ls-files -v | grep -q "^S "`)
	check("")
	in(`cd "$HOME/work/again"; n=$(printf "caf\351"); echo a > "$n"; git add "$n"; git commit -q -m latin; git push -q -f origin HEAD:refs/heads/files 2>/dev/null; git fetch -q; git update-index --assume-unchanged "$n"`)
	check("")
	in(`cd "$HOME/work/again"; echo b > "$(printf "caf\351")"`)
	check("./again: changes not committed that git status hides")
	// Work that the journal does not show, or no more. The other clones were made by somebody else.
	const by = `cd "$HOME/work"; rm -rf again; git clone -q "$HOME/remote" again 2>/dev/null; cd again; export GIT_COMMITTER_EMAIL=me@example.com; git config user.name me; git config user.email me@example.com; `
	for _, work := range []string{
		`git worktree add -q --detach ../wt 2>/dev/null; cd ../wt; git commit -q --allow-empty -m w; git branch keep; cd ../again; git worktree remove ../wt`,
		`git update-ref refs/heads/plumbing $(git commit-tree -m p HEAD^{tree})`,
		`git checkout -q -b old; git commit -q --allow-empty -m o; git reflog expire --expire=now --all; git checkout -q -b newer origin/HEAD`,
		`git clone -q . "$HOME/outside" 2>/dev/null; git -C "$HOME/outside" commit -q --allow-empty -m f; git fetch -q "$HOME/outside" HEAD:fetched; rm -rf "$HOME/outside"`,
		`GIT_COMMITTER_EMAIL=b@example.com git commit -q --allow-empty -m b; git reflog expire --expire=now --all`,
		`git fetch -q origin pull/1/head:pr1; git checkout -q pr1; GIT_COMMITTER_EMAIL=b@example.com git commit -q --allow-empty -m b; git reflog expire --expire=now --all`,
		`GIT_COMMITTER_EMAIL=b@example.com git -c core.logAllRefUpdates=false commit -q --allow-empty -m b`,
	} {
		in(by + work)
		check("./again: commits not pushed")
	}
	// Somebody else's pull request, updated.
	in(`cd "$HOME/other"; git checkout -q --detach release; git commit -q --allow-empty -m a; git push -q origin HEAD:refs/pull/2/head 2>/dev/null
` + by + `git fetch -q origin pull/2/head:pr2; git checkout -q pr2; GIT_COMMITTER_EMAIL=b@example.com git -C "$HOME/other" commit -q --allow-empty -m b; git -C "$HOME/other" push -q origin HEAD:refs/pull/2/head 2>/dev/null; git pull -q --ff-only origin pull/2/head`)
	in(`rm -rf "$HOME/work/wt"`)
	check("")
	in(`cd "$HOME/work/again"; git reflog expire --expire=now --all`) // the remote says it alone
	check("")
	// Somebody else's branch and pull request, fetched, then replaced on the remote: only the journal says where they came from.
	for _, from := range []struct{ ref, fetch string }{
		{"refs/heads/redone", `git fetch -q; git checkout -q -b l origin/redone`},
		{"refs/pull/3/head", `git fetch -q origin pull/3/head:pr3`},
		{"refs/heads/redone", `git fetch -q; git checkout -q -b l release; git rebase -q origin/redone`}, // nothing of its own
	} {
		redo := `cd "$HOME/other"; git checkout -q --detach release; git commit -q --allow-empty -m "$(date +%N)"; git push -q -f origin HEAD:` + from.ref + ` 2>/dev/null; `
		in(by + redo + `cd "$HOME/work/again"; ` + from.fetch + `; ` + redo + `cd "$HOME/work/again"; git fetch -q`)
		check("")
	}
	// Pushed, then overwritten by a push from here: only a branch of here holds the first version.
	in(by + `git checkout -q -b topic2; git commit -q --allow-empty -m first; git push -q origin topic2 2>/dev/null; git branch backup; git commit -q --amend --allow-empty -m second`)
	check("./again: commits not pushed")
	in(`cd "$HOME/work/again"; git push -q -f origin topic2 2>/dev/null`)
	check("./again: commits not pushed")
	in(`cd "$HOME/work/again"; git branch -q -D backup`)
	check("")
	// The same, where the journal also says that the first version was fetched.
	const first = `git checkout -q -b topic3; git commit -q --allow-empty -m "$(date +%N)"; git branch backup; `
	const second = `; git commit -q --amend --allow-empty -m second; git push -q -f "$HOME/remote" HEAD:refs/heads/topic3 2>/dev/null; git fetch -q`
	for _, work := range []string{
		by + first + `git push -q -f "$HOME/remote" topic3 2>/dev/null; git fetch -q` + second,
		by + `git checkout -q -b topic3; git commit -q --allow-empty -m "$(printf "caf\351")"; git branch backup; git push -q -f "$HOME/remote" topic3 2>/dev/null; git fetch -q` + second,
		by + first + `git push -q -f origin topic3 2>/dev/null` + second + `; rm -rf .git/logs/HEAD .git/logs/refs/heads`,
		by + first + `git push -q -f origin topic3 2>/dev/null; git remote rename origin up 2>/dev/null` + second,
		by + `cd ..; rm -rf again; git clone -q --depth 1 "file://$HOME/remote" again 2>/dev/null; cd again; ` + first + `git push -q -f origin topic3 2>/dev/null; git remote set-branches --add origin topic3; git fetch -q` + second,
	} {
		in(work)
		check("./again: commits not pushed")
	}
	// A clone that says it is bare, with its .git as a folder or elsewhere.
	in(by + `git config core.bare true; touch new`)
	check("./again: cannot be read by git")
	in(`cd "$HOME/work/again"; git config core.bare false; mv .git "$HOME/moved.git"; echo "gitdir: $HOME/moved.git" > .git; git config core.bare true`)
	check("./again: cannot be read by git")
	in(`cd "$HOME/work/again"; git config core.bare false`)
	check("./again: changes not committed")
	in(`rm -rf "$HOME/moved.git"`)
	in(`cd "$HOME/work"; rm -rf again; git init -q again; cd again; touch new; git config core.bare true`)
	check("./again: cannot be read by git")
	// A branch pushed from a clone of one branch, of which git keeps no trace, then without its remote.
	in(by + `cd ..; rm -rf again; git clone -q --depth 1 "file://$HOME/remote" again 2>/dev/null; cd again; git checkout -q -b topic; git commit -q --allow-empty -m t; git push -q origin HEAD:refs/heads/topic 2>/dev/null`)
	check("")
	in(`mv "$HOME/remote" "$HOME/gone"`)
	check("./again: commits not pushed (a remote did not answer)")
	in(`mv "$HOME/gone" "$HOME/remote"`)
	check("")
	// A commit of here put behind one that the remote holds, as people do to join an old history.
	in(by + `git checkout -q --detach; git commit -q --allow-empty -m g; git tag old; git checkout -q -; git replace --graft HEAD old`)
	check("./again: commits not pushed")
	in(`cd "$HOME/work/again"; git replace -d HEAD >/dev/null; echo "$(git rev-parse HEAD) $(git rev-parse old)" > .git/info/grafts`)
	check("./again: commits not pushed")
	in(`rm -rf "$HOME/work/again"`)
	check("")
	in(`mkdir -p "$HOME/work/$(printf 'x\033[2Jy')"; cd "$HOME/work/x"*; git init -q; touch new`)
	if err := l.unpushed(ctx, vm); err == nil || strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("%q", err)
	}
	in(`rm -rf "$HOME/work/x"*; mkdir "$HOME/work/broken"; echo gitdir: /none > "$HOME/work/broken/.git"`)
	check("./broken: cannot be read by git")
	if os.Geteuid() != 0 { // root reads any folder
		path, bin := os.Getenv("PATH"), t.TempDir()
		sudo := func(script string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // it is run
				t.Fatal(err)
			}
		}
		t.Setenv("PATH", bin+":"+path)
		in(`mkdir -p "$HOME/work/data/base"; chmod 000 "$HOME/work/data"`)
		sudo("exit 1")
		check("./data: cannot be read")
		check("./broken: cannot be read by git") // the search goes on
		in(`mv "$HOME/work/broken" "$HOME/broken"`)
		// One that opens the folder for as long as its command runs.
		sudo(`shift; chmod 700 "$2"; "$@"; s=$?; chmod 000 "$2"; exit $s`)
		check("")
		in(`chmod 700 "$HOME/work/data"; git init -q "$HOME/work/data/base/clone"; chmod 000 "$HOME/work/data"`)
		check("./data: cannot be read")
		in(`chmod 700 "$HOME/work/data"; rm -rf "$HOME/work/data"`)
		// In a clone, where git status does not say what it could not read: a new file, a tracked one, and ignored folders.
		const closed = "./again/data: cannot be read, and may hold changes not committed"
		in(by + `mkdir data; echo a > data/f; chmod 000 data`)
		check(closed)
		in(`cd "$HOME/work/again"; echo /data/ > .git/info/exclude`)
		check("")
		in(`cd "$HOME/work/again"; chmod 700 data; git add -f data; git commit -q -m data; git push -q origin HEAD:refs/heads/closed 2>/dev/null; git fetch -q; echo b > data/f; chmod 000 data`)
		check(closed)
		in(`cd "$HOME/work/again"; : > .git/info/exclude`)
		check(closed)
		in(`cd "$HOME/work/again"; chmod 700 data; git checkout -q data; mkdir -p out/data; echo a > out/data/f; echo /out/ > .git/info/exclude; chmod 000 out/data`)
		check("")
		in(`chmod 700 "$HOME/work/again/out/data"; rm -rf "$HOME/work/again"; mv "$HOME/broken" "$HOME/work/broken"`)
		t.Setenv("PATH", path)
	}

	in(`mkdir -p "$HOME/.claude/projects/p"; cd "$HOME/.claude/projects/p"; echo a > a.jsonl; echo b > -b.jsonl; ln a.jsonl same.jsonl; ln -s /etc/passwd link; ln -s /etc dir`)
	f, err := manifest.Look(l.Dir, "dev")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.collect(ctx, f); err != nil {
		t.Fatal(err)
	}
	if files := l.quarantine(t); len(files) != 3 { // both names of the file that has two
		t.Errorf("collected: %v", files)
	}
	in(`mv "$HOME/.claude/projects" "$HOME/elsewhere"; ln -s "$HOME/elsewhere" "$HOME/.claude/projects"`)
	if _, err := l.collect(ctx, f); err == nil {
		t.Error("transcripts behind a link are missed without a word")
	}
	in(`rm "$HOME/.claude/projects"; mv "$HOME/elsewhere" "$HOME/.claude/projects"`)
	if os.Geteuid() != 0 {
		in(`chmod 000 "$HOME/.claude"`)
		if _, err := l.collect(ctx, f); err == nil {
			t.Error("transcripts in a closed folder are missed without a word")
		}
		in(`chmod 700 "$HOME/.claude"`)
	}
	in(`mv "$HOME/.claude" "$HOME/elsewhere"`)
	if _, err := l.collect(ctx, f); err != nil {
		t.Errorf("an agent that never ran has no transcripts: %v", err)
	}
	in(`mv "$HOME/elsewhere" "$HOME/.claude"; mkdir -p "$HOME/inbox/folder"`)
	if err := l.Run(ctx, vm, strings.NewReader("whole"), io.Discard, "sh", "-c", receive, "sh", "folder", "5"); err == nil {
		t.Error("a file that a folder has the name of is accepted")
	}
	in(`rmdir "$HOME/inbox/folder"`)
	if err := l.Run(ctx, vm, strings.NewReader("cut"), io.Discard, "sh", "-c", receive, "sh", "f", "11"); err == nil {
		t.Error("a file cut on its way is accepted")
	}
	if left, _ := os.ReadDir(filepath.Join(home, "inbox")); len(left) > 0 {
		t.Errorf("left in the inbox: %v", left)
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
