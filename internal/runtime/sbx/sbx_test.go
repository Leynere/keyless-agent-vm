package sbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/runtime"
)

const vm = "kav-test-0a1b2c3d"

var password = strings.Repeat("0123456789abcdef", 2)

func sized(cpus int, memory, disk string) *config.Sandbox {
	return &config.Sandbox{Name: "test", Resources: config.Resources{CPUs: cpus, Memory: memory, Disk: disk}}
}

// asSet is written out again: a setting that the adapter no longer checks is seen here.
func asSet() map[string]any {
	return map[string]any{
		"browser.enabled": false, "claude.chrome": false, "claude.remoteControl": false, "clipboard.imagePaste": false,
		"clipboard.textCopy": false, "clipboard.textPaste": false, "kit.shortcuts.shell": "", "mcp.forceLocalGateway": false,
		"model.providers": map[string]any{}, "model.server.enabled": false, "mounts.allowSensitiveState": false, "no_proxy": "",
		"no_proxy.sandbox": "", "platform.images.registryMirror": "", "platform.images.useDHI": false, "proxy": "",
		"proxy.sandbox": "", "secret.allowPlaintextHTTP": "none", "skills.defaultMode": "off", "ssh.agentForwardingEnabled": false,
		"ssh.autoCreate": false, "telemetry.disabled": true,
	}
}

// stand gives an adapter on the stand-in, and its folder.
func stand(t *testing.T) (*Runtime, string) {
	t.Helper()
	dir := t.TempDir()
	(&world{Client: Version, Server: Version, Settings: asSet(), VMs: map[string]*fakeVM{"not-mine": {Status: "stopped"}}, Rules: defaults()}).save(dir)
	t.Setenv("KAV_FAKE", dir)
	t.Setenv("GORACE", "atexit_sleep_ms=0") // for the stand-in: with -race, each of its hundreds of runs would end with a second of sleep
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &Runtime{self, filepath.Join(dir, "run"), func(string) (Way, error) { return Way{8099, password}, nil }}, dir
}

func change(dir string, f func(*world)) {
	w := loadWorld(dir)
	f(w)
	w.save(dir)
}

// contract is what the core expects of a runtime, tried on the stand-in and on the real sbx.
func contract(t *testing.T, r *Runtime) {
	ctx, c := t.Context(), sized(2, "2G", "25G")
	state := func(want runtime.State) {
		t.Helper()
		states, err := r.States(ctx)
		if err != nil || states[vm] != want {
			t.Fatalf("the VM is %q, not %q (%v)", states[vm], want, err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(r.Check(ctx, c))
	state("")
	must(r.Delete(ctx, vm)) // one that does not exist
	if r.Stop(ctx, vm) == nil || r.Start(ctx, vm) == nil || r.Audit(ctx, vm) == nil {
		t.Fatal("a VM that does not exist was stopped, started or audited")
	}
	state("")
	must(r.Create(ctx, vm, c))
	state(runtime.Running)
	must(r.Audit(ctx, vm))
	if r.Create(ctx, vm, c) == nil {
		t.Fatal("the same VM was made twice")
	}

	blob := make([]byte, 3_000_000)
	_, _ = rand.NewChaCha8([32]byte{}).Read(blob)
	var out bytes.Buffer
	must(r.Run(ctx, vm, bytes.NewReader(blob), &out, "cat"))
	if !bytes.Equal(out.Bytes(), blob) {
		t.Error("what goes through a command is changed")
	}
	out.Reset()
	hard := []string{"a b", `c"d`, `e\f`, `g\"h`, `i\`, "", "$HOME", "*", "é", "--", "-x", "%PATH%", "j\nk", "`id`", "$(id)"}
	must(r.Run(ctx, vm, nil, &out, append([]string{"printf", "[%s]"}, hard...)...))
	if want := "[" + strings.Join(hard, "][") + "]"; out.String() != want {
		t.Errorf("arguments: %q, not %q", out.String(), want)
	}
	if r.Run(ctx, vm, nil, &out, "false") == nil || r.Run(ctx, vm, nil, &out, "kav-none") == nil {
		t.Error("a command that failed passes for one that did not")
	}

	must(r.Stop(ctx, vm))
	state(runtime.Stopped)
	must(r.Stop(ctx, vm))
	must(r.Start(ctx, vm))
	must(r.Start(ctx, vm))
	state(runtime.Running)
	must(r.Audit(ctx, vm))
	must(r.Delete(ctx, vm))
	state("")
	must(r.Delete(ctx, vm))
}

func TestContract(t *testing.T) {
	r, dir := stand(t)
	contract(t, r)
	w := loadWorld(dir)
	if w.VMs["not-mine"] == nil {
		t.Error("another VM was deleted")
	}
	if w.Docker != "5g" {
		t.Errorf("Docker's disk: %q", w.Docker)
	}
	url := "http://kav:" + password + "@host.docker.internal:8099"
	if want := []string{"HTTP_PROXY=" + url, "HTTPS_PROXY=" + url, "http_proxy=" + url, "https_proxy=" + url}; !slices.Equal(w.Env, want) {
		t.Errorf("the VM's variables: %q", w.Env)
	}
	for _, call := range w.Calls {
		if strings.Contains(strings.Join(call, " "), password) {
			t.Errorf("the password is on a command line: %q", call)
		}
	}
	if want := []string{"create", "--name", vm, "--no-progress", "--skills", "off", "--static-mcp", "none", "--cpus", "2", "--memory", "2g"}; !slices.Equal(w.Calls[0][:len(want)], want) || w.Calls[0][len(w.Calls[0])-1] != base {
		t.Errorf("create: %q", w.Calls[0])
	}
	if want := []string{"run", "-d", "--name", vm}; !slices.Equal(w.Calls[2], want) {
		t.Errorf("the VM is not kept running with nobody in it: %q", w.Calls[2])
	}
}

func TestPasswordFileIsDeleted(t *testing.T) {
	r, dir := stand(t)
	left := func() []string { l, _ := filepath.Glob(filepath.Join(r.dir, "*")); return l }
	for _, fail := range []string{"", "create"} {
		change(dir, func(w *world) { w.Fail = fail; delete(w.VMs, vm) })
		if err := r.Create(t.Context(), vm, sized(1, "1G", "21G")); (err != nil) != (fail != "") {
			t.Fatal(err)
		}
		if l := left(); len(l) > 0 {
			t.Errorf("left: %q", l)
		}
	}
	if _, err := r.environment(vm, Way{8099, password}); err != nil { // as a create that was killed leaves it
		t.Fatal(err)
	}
	if _, err := r.environment(vm, Way{8099, password}); err == nil {
		t.Error("the password is written to a file that was there already")
	}
	if err := r.Delete(t.Context(), vm); err != nil || len(left()) > 0 {
		t.Errorf("left after destroy: %q, %v", left(), err)
	}
}

func TestEachSettingIsChecked(t *testing.T) {
	r, dir := stand(t)
	change(dir, func(w *world) {
		for key := range w.Settings {
			w.Settings[key] = "changed"
		}
	})
	err := r.Check(t.Context(), sized(1, "1G", "30G"))
	for key := range asSet() {
		if err == nil || !strings.Contains(err.Error(), "setting "+key+" must be") {
			t.Errorf("%s is not checked: %v", key, err)
		}
	}
}

func TestCreateRefuses(t *testing.T) {
	for says, change1 := range map[string]func(*world){
		"it failed": func(w *world) { w.Fail = "policy allow" },
		"sbx/other": func(w *world) { w.Kit = "docker.io/sbx/other@" + digest },
		"sha256:0":  func(w *world) { w.Digest = "sha256:0" },
	} {
		r, dir := stand(t)
		change(dir, change1)
		if err := r.Create(t.Context(), vm, sized(1, "1G", "30G")); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
	}
}

// What starts with a VM runs before Audit: what changed while the VM was stopped is seen first.
func TestStartRefuses(t *testing.T) {
	inspect := func(key string, value any) func(*world) {
		return func(w *world) { w.VMs[vm].More = map[string]any{key: value} }
	}
	for name, c1 := range map[string]struct {
		change func(*world)
		says   string
		check  bool // Check, which knows no VM, refuses it too
	}{
		"a rule for all": {func(w *world) { w.Rules = append(w.Rules, allowAll()) }, "opens more", true},
		"another VM's for all": {func(w *world) {
			a := allow("not-mine", "example.com")
			a["applies_to"] = "all"
			w.VMs["not-mine"].Rules = append(w.VMs["not-mine"].Rules, a)
		}, "opens more", true},
		"one more for the VM":  {func(w *world) { w.VMs[vm].Rules = append(w.VMs[vm].Rules, allow(vm, "example.com")) }, "opens more", false},
		"none for the VM":      {func(w *world) { w.VMs[vm].Rules = nil }, "no rule for", false},
		"the SSH agent open":   {func(w *world) { w.Settings["ssh.agentForwardingEnabled"] = true }, "ssh.agentForwardingEnabled", true},
		"another daemon":       {func(w *world) { w.Server = "v0.58.0" }, "daemon", true},
		"a folder":             {inspect("host_mounts", []any{map[string]any{"source": "C:/"}}), "a folder of my", false},
		"a folder added since": {inspect("runtime_mounts", []any{"C:/"}), "a folder of my", false},
		"a working folder":     {inspect("working_dir", "C:/work"), "a folder of my", false},
		"an MCP server":        {inspect("mcp_servers", []any{"notion"}), "MCP servers of my", false},
		"any MCP server":       {inspect("mcp_mode", "dynamic"), "MCP servers of my", false},
		"another network":      {inspect("network", "not-mine"), "network of another", false},
		"a kit added since":    {inspect("kits", []any{base, "./mixin"}), "./mixin", false},
		"no kit":               {inspect("kits", []any{}), "is made from", false},
		"another image":        {inspect("image_digest", "sha256:0"), "sha256:0", false},
	} {
		r, dir := stand(t)
		change(dir, func(w *world) { w.VMs["not-mine"].Rules = []map[string]any{allow("not-mine", "example.com")} })
		c := sized(1, "1G", "30G")
		if err := errors.Join(r.Create(t.Context(), vm, c), r.Stop(t.Context(), vm), r.Start(t.Context(), vm), r.Stop(t.Context(), vm), r.Check(t.Context(), c)); err != nil {
			t.Fatal("refused before the change:", err)
		}
		change(dir, c1.change)
		if err := r.Start(t.Context(), vm); err == nil || !strings.Contains(err.Error(), c1.says) || loadWorld(dir).VMs[vm].Status != "stopped" {
			t.Errorf("%s: the VM was started, or refused for something else (%v)", name, err)
		}
		if err := r.Check(t.Context(), c); (err != nil) != c1.check {
			t.Errorf("%s: Check says %v", name, err)
		}
	}
}

// sbx may say less of a stopped VM: Start passes it, and Audit refuses it if sbx still does not say it.
func TestStartLeavesToAuditWhatIsNotTold(t *testing.T) {
	r, dir := stand(t)
	if err := errors.Join(r.Create(t.Context(), vm, sized(1, "1G", "30G")), r.Stop(t.Context(), vm)); err != nil {
		t.Fatal(err)
	}
	change(dir, func(w *world) {
		w.VMs[vm].More = map[string]any{"host_mounts": "gone", "runtime_mounts": nil, "working_dir": nil, "mcp_servers": "gone", "mcp_mode": "gone", "network": "gone", "kits": "gone", "image_digest": "gone"}
	})
	if err := r.Start(t.Context(), vm); err != nil {
		t.Error(err)
	}
	if err := r.Audit(t.Context(), vm); err == nil || !strings.Contains(err.Error(), "does not say") {
		t.Error(err)
	}
}

func TestCheckRefuses(t *testing.T) {
	good := sized(1, "1G", "30G")
	for name, c := range map[string]struct {
		change func(*world)
		config *config.Sandbox
		says   string
	}{
		"another client":      {func(w *world) { w.Client = "v0.58.0" }, good, Version},
		"another daemon":      {func(w *world) { w.Server = "v0.56.0" }, good, Version},
		"no daemon":           {func(w *world) { w.Server = "" }, good, Version},
		"the browser open":    {func(w *world) { w.Settings["browser.enabled"] = true }, good, "browser.enabled must be false"},
		"a setting gone":      {func(w *world) { delete(w.Settings, "clipboard.textCopy") }, good, "clipboard.textCopy"},
		"false as a text":     {func(w *world) { w.Settings["ssh.autoCreate"] = "false" }, good, "ssh.autoCreate"},
		"an upstream proxy":   {func(w *world) { w.Settings["proxy.sandbox"] = "direct" }, good, "proxy.sandbox"},
		"a model's provider":  {func(w *world) { w.Settings["model.providers"] = map[string]any{"a": "b"} }, good, "model.providers"},
		"sbx failing":         {func(w *world) { w.Fail = "settings" }, good, "it failed"},
		"no room for Docker":  {nil, sized(1, "1G", "20G"), "resources.disk"},
		"too much memory":     {nil, sized(1, "9999G", "30G"), "resources.memory"},
		"too many processors": {nil, sized(goruntime.NumCPU()+1, "1G", "30G"), "resources.cpus"},
	} {
		t.Run(name, func(t *testing.T) {
			r, dir := stand(t)
			if err := r.Check(t.Context(), good); err != nil {
				t.Fatal("refused before the change:", err)
			}
			if c.change != nil {
				change(dir, c.change)
			}
			if err := r.Check(t.Context(), c.config); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%v", err)
			}
		})
	}
}

func TestMemory(t *testing.T) {
	n, err := memory()
	if err != nil || n < 1<<30 || n > 1<<44 {
		t.Fatalf("this machine has %d bytes of memory (%v)", n, err)
	}
	r, _ := stand(t)
	if err := r.Check(t.Context(), sized(1, fmt.Sprintf("%dG", n>>30), "30G")); err != nil {
		t.Error("all the memory of this machine:", err)
	}
	if err := r.Check(t.Context(), sized(1, fmt.Sprintf("%dG", n>>30+1), "30G")); err == nil || !strings.Contains(err.Error(), "resources.memory") {
		t.Error("more than this machine has:", err)
	}
}

func TestAuditRefuses(t *testing.T) {
	inspect := func(key string, value any) func(*world) {
		return func(w *world) { w.VMs[vm].More = map[string]any{key: value} }
	}
	rule := func(key string, value any) func(*world) { return func(w *world) { w.VMs[vm].Rules[0][key] = value } }
	add := func(f func(map[string]any)) func(*world) {
		return func(w *world) {
			a := allow(vm, "localhost:8099")
			f(a)
			w.VMs[vm].Rules = append(w.VMs[vm].Rules, a)
		}
	}
	for name, c := range map[string]struct {
		change func(*world)
		says   string
	}{
		"a folder":                       {inspect("host_mounts", []any{map[string]any{"source": "C:/"}}), "a folder of my"},
		"a folder added while it runs":   {inspect("runtime_mounts", []any{"C:/"}), "a folder of my"},
		"a working folder":               {inspect("working_dir", "C:/work"), "a folder of my"},
		"an MCP server":                  {inspect("mcp_servers", []any{"notion"}), "MCP servers of my"},
		"MCP servers added at any time":  {inspect("mcp_mode", "dynamic"), "MCP servers of my"},
		"a kit added since":              {inspect("kits", []any{base, "./mixin"}), "./mixin"},
		"another image":                  {inspect("image_digest", "sha256:0"), "sha256:0"},
		"kits not told":                  {inspect("kits", "gone"), "does not say what"},
		"the image not told":             {inspect("image_digest", "gone"), "does not say what"},
		"rules shared with others":       {inspect("network_policy", map[string]any{"scope": "global"}), "of its own"},
		"another network":                {inspect("network", "c1"), "network of another"},
		"another VM's answer":            {inspect("name", "c1"), "answers for"},
		"a published port":               {inspect("ports", []any{"8080"}), "does not know"},
		"a secret":                       {inspect("secrets", []any{"github"}), "does not know"},
		"no rule":                        {func(w *world) { w.VMs[vm].Rules = nil }, "no rule for"},
		"another port":                   {rule("resources", []any{"localhost:8100"}), "opens more"},
		"every port":                     {rule("resources", []any{"localhost"}), "opens more"},
		"two addresses":                  {rule("resources", []any{"localhost:8099", "example.com"}), "opens more"},
		"UDP":                            {rule("actions", []any{"net:connect:tcp", "net:connect:udp"}), "opens more"},
		"a rule for all the VMs":         {rule("applies_to", "all"), "opens more"},
		"a rule off":                     {rule("status", "inactive"), "opens more"},
		"a field that is not known":      {rule("except", "x"), "does not know"},
		"one more host":                  {add(func(a map[string]any) { a["resources"] = []any{"example.com:443"} }), "opens more"},
		"another VM's rule":              {add(func(a map[string]any) { a["scope"], a["applies_to"] = "sandbox:c1", "sandbox:c1" }), "opens more"},
		"a file rule of another name":    {add(func(a map[string]any) { a["resource_type"] = "filesystem:write" }), "opens more"},
		"a network rule posing as files": {add(func(a map[string]any) { a["id"] = "default-fs-read-allow-all"; a["resources"] = []any{"**"} }), "opens more"},
		"a decision that is not known":   {add(func(a map[string]any) { a["decision"] = "ask" }), "opens more"},
		"everything open":                {func(w *world) { w.Rules = append(w.Rules, allowAll()) }, "opens more"},
		"folders not told":               {inspect("host_mounts", "gone"), "does not say"},
		"folders added not told":         {inspect("runtime_mounts", nil), "does not say"},
		"a working folder not told":      {inspect("working_dir", nil), "does not say"},
		"MCP servers not told":           {inspect("mcp_servers", "gone"), "does not say"},
		"how MCP servers come not told":  {inspect("mcp_mode", "gone"), "does not say"},
		"its port refused":               {add(func(a map[string]any) { a["decision"] = "deny" }), "closes the VM's port"},
		"every port refused":             {add(func(a map[string]any) { a["decision"], a["resources"] = "deny", []any{"localhost"} }), "closes the VM's port"},
		"nothing refused by default":     {func(w *world) { w.Rules = w.Rules[:2] }, "by default"},
		"the refusal off":                {func(w *world) { w.Rules[2]["status"] = "inactive" }, "by default"},
		"a refusal of one host":          {func(w *world) { w.Rules[2]["resources"] = []any{"example.com"} }, "by default"},
		"a setting changed since":        {func(w *world) { w.Settings["browser.enabled"] = true }, "browser.enabled"},
		"sbx changed since":              {func(w *world) { w.Server = "v0.58.0" }, "daemon"},
		"two answers":                    {func(w *world) { w.Noise = "{}" }, "more than one"},
		"an answer cut":                  {func(w *world) { w.Noise = "]" }, "more than one"},
	} {
		t.Run(name, func(t *testing.T) {
			r, dir := stand(t)
			if err := errors.Join(r.Create(t.Context(), vm, sized(1, "1G", "30G")), r.Audit(t.Context(), vm)); err != nil {
				t.Fatal("refused before the change:", err)
			}
			change(dir, c.change)
			if err := r.Audit(t.Context(), vm); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%v", err)
			}
		})
	}
}

func TestAuditPassesOneMoreRefusal(t *testing.T) {
	r, dir := stand(t)
	if err := r.Create(t.Context(), vm, sized(1, "1G", "30G")); err != nil {
		t.Fatal(err)
	}
	change(dir, func(w *world) {
		deny := allow(vm, "example.com")
		deny["decision"] = "deny"
		off := allow(vm, "localhost:8099")
		off["decision"], off["status"] = "deny", "inactive"
		files := allow(vm, "**")
		files["decision"], files["resource_type"] = "deny", "filesystem:write"
		w.VMs[vm].Rules = append(w.VMs[vm].Rules, deny, off, files)
	})
	if err := r.Audit(t.Context(), vm); err != nil {
		t.Error(err)
	}
}

func TestDeleteSaysWhatIsLeft(t *testing.T) {
	r, dir := stand(t)
	if err := r.Create(t.Context(), vm, sized(1, "1G", "30G")); err != nil {
		t.Fatal(err)
	}
	change(dir, func(w *world) { w.Fail = "rm" })
	if r.Delete(t.Context(), vm) == nil {
		t.Error("the VM is still there")
	}
	if err := r.Delete(t.Context(), "kav-none"); err != nil {
		t.Error("nothing is left of this one:", err)
	}
	change(dir, func(w *world) { w.Fail = "rm"; w.Noise = "]" })
	if r.Delete(t.Context(), vm) == nil {
		t.Error("nobody knows if the VM is still there")
	}
}

func TestStateNotKnown(t *testing.T) {
	r, dir := stand(t)
	change(dir, func(w *world) { w.VMs["not-mine"].Status = "paused"; w.Fail = "rm" })
	if states, err := r.States(t.Context()); err != nil || states["not-mine"] != "paused" {
		t.Error(states, err)
	}
	if r.Delete(t.Context(), "not-mine") == nil {
		t.Error("a VM in a state that is not known passes for deleted")
	}
}

func TestErrorsAreText(t *testing.T) {
	r, dir := stand(t)
	change(dir, func(w *world) { w.Fail = "stop" })
	err := r.Stop(t.Context(), vm)
	if err == nil || !strings.Contains(err.Error(), "it failed") || strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("%q", err)
	}
}

func TestTail(t *testing.T) {
	var w tail
	for range 10 {
		if n, err := w.Write(bytes.Repeat([]byte("a"), 3000)); n != 3000 || err != nil {
			t.Fatal(n, err)
		}
	}
	_, _ = w.Write([]byte("end"))
	if len(w.kept) != 1024 || !strings.HasSuffix(string(w.kept), "aend") {
		t.Errorf("%d bytes kept", len(w.kept))
	}
}

func TestEnvironmentIsNotPassed(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "SSH_AUTH_SOCK", "DOCKER_SANDBOXES_PROXY", "DOCKER_HOST", "SBX_ANY"} {
		t.Setenv(name, "x")
	}
	t.Setenv("KAV_KEPT", "x")
	r := &Runtime{command: "sbx"}
	c := r.prepare(context.Background(), []string{"DOCKER_SANDBOXES_DOCKER_SIZE=5g"}, "ls")
	if c.WaitDelay == 0 || c.SysProcAttr == nil || reflect.ValueOf(*c.SysProcAttr).IsZero() {
		t.Error("sbx can keep the CLI waiting, or gets the Ctrl+C of its terminal")
	}
	if r.terminal(context.Background(), vm, nil).SysProcAttr != nil {
		t.Error("a shell does not have the terminal, or not its Ctrl+C")
	}
	env := c.Env
	for _, v := range env {
		name, _, _ := strings.Cut(strings.ToUpper(v), "=")
		if name != "DOCKER_SANDBOXES_DOCKER_SIZE" && (strings.HasSuffix(name, "_PROXY") || strings.HasPrefix(name, "DOCKER_") || strings.HasPrefix(name, "SBX_") || name == "SSH_AUTH_SOCK") {
			t.Errorf("sbx gets %s", name)
		}
	}
	if !slices.Contains(env, "KAV_KEPT=x") || !slices.Contains(env, "DOCKER_SANDBOXES_DOCKER_SIZE=5g") {
		t.Error("sbx misses a variable")
	}
}

func TestInterrupted(t *testing.T) {
	r, _ := stand(t)
	ctx, stop := context.WithTimeout(t.Context(), time.Nanosecond)
	defer stop()
	if err := r.Stop(ctx, "not-mine"); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}
