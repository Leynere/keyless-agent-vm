package sbx

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
)

// The test binary is also a stand-in for sbx: it answers as the pinned version did when it was recorded.
func TestMain(m *testing.M) {
	if dir := os.Getenv("KAV_FAKE"); dir != "" {
		os.Exit(play(dir, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// world is what the stand-in remembers, in a file.
type world struct {
	Client, Server string
	Settings       map[string]any
	VMs            map[string]*fakeVM
	Rules          []map[string]any // of the whole of sbx
	Fail           string           // the command that fails
	Calls          [][]string
	Env            []string // of the last create
	Docker         string   // the size asked for Docker's disk
	Kit            string   // what a VM is made from, instead of what was asked
	Digest         string   // and its digest
	Noise          string   // written after each answer in JSON
}

type fakeVM struct {
	Status string
	Kit    string
	Rules  []map[string]any
	More   map[string]any // changes to what inspect says
}

func defaults() []map[string]any {
	file := func(what string, actions ...any) map[string]any {
		id := "default-fs-" + what + "-allow-all"
		return map[string]any{"id": id, "name": id, "policy_id": "local-policy", "scope": "global", "applies_to": "all",
			"resource_type": "filesystem:" + what, "decision": "allow", "resources": []any{"**"}, "origin": "local", "layer": "local",
			"status": "active", "editable": false, "provenance": map[string]any{"created_via": "default"}, "actions": actions}
	}
	return []map[string]any{
		file("read", "fs:mount:read"), file("write", "fs:mount:read", "fs:mount:write"),
		{"id": "default-deny-all", "name": "default-deny-all", "policy_name": "default-deny-all", "scope": "global", "applies_to": "all",
			"resource_type": "network", "decision": "deny", "resources": []any{"**"}, "origin": "local", "layer": "local", "status": "active",
			"reason": "Implicit fallback when no applicable policy decides the request.", "editable": false,
			"actions": []any{"net:connect:tcp", "net:connect:udp"}},
	}
}

func allow(vm, address string) map[string]any {
	return map[string]any{"id": "0-1", "name": "0-1", "policy_id": "0-2", "scope": "sandbox:" + vm, "applies_to": "sandbox:" + vm,
		"resource_type": "network", "decision": "allow", "resources": []any{address}, "origin": "scoped", "layer": "local", "status": "active",
		"editable": true, "sandbox_id": vm, "provenance": map[string]any{"created_via": "added"}, "actions": []any{"net:connect:tcp"}}
}

// allowAll opens the whole network to all the VMs.
func allowAll() map[string]any {
	return map[string]any{"id": "x", "scope": "global", "applies_to": "all", "resource_type": "network", "decision": "allow",
		"resources": []any{"**"}, "status": "active"}
}

func loadWorld(dir string) *world {
	w := &world{}
	b, err := os.ReadFile(filepath.Join(dir, "world.json"))
	if err == nil {
		err = json.Unmarshal(b, w)
	}
	if err != nil {
		panic(err)
	}
	return w
}

func (w *world) save(dir string) {
	b, err := json.Marshal(w)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "world.json"), b, 0o600)
	}
	if err != nil {
		panic(err)
	}
}

func play(dir string, args []string) int {
	w := loadWorld(dir)
	writes := func() { w.Calls = append(w.Calls, args); w.save(dir) } // the reads run at the same time: they write nothing
	fail := func(code int, text string) int {
		fmt.Fprintln(os.Stderr, "error: "+text)
		return code
	}
	answer := func(v any) int {
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b) + w.Noise)
		return 0
	}
	args = slices.DeleteFunc(args, func(a string) bool { return a == "--no-input" })
	if args[0] == w.Fail || strings.Join(args[:min(2, len(args))], " ") == w.Fail {
		return fail(1, "it failed \x1b[31mhere")
	}
	after := func(flag string) string {
		if i := slices.Index(args, flag); i >= 0 {
			return args[i+1]
		}
		return ""
	}
	missing := func(name string) string { return "sandbox '" + name + "' not found\n  try: sbx ls" }
	switch args[0] {
	case "version":
		return answer(map[string]any{"client": map[string]any{"version": w.Client}, "server": map[string]any{"state": "running", "version": w.Server}})
	case "settings":
		var list []map[string]any
		for k, v := range w.Settings {
			list = append(list, map[string]any{"key": k, "value": v, "type": "any", "source": "default"})
		}
		return answer(list)
	case "ls":
		list := []map[string]any{}
		for name, vm := range w.VMs {
			list = append(list, map[string]any{"name": name, "status": vm.Status, "agent": "shell", "cpus": 2})
		}
		return answer(list)
	case "create":
		name := after("--name")
		if w.VMs[name] != nil {
			return fail(1, "sandbox '"+name+"' already exists; connect to the existing sandbox")
		}
		b, err := os.ReadFile(after("--env-file"))
		if err != nil {
			return fail(1, err.Error())
		}
		if s, err := os.Stat(after("--env-file")); err != nil || goruntime.GOOS != "windows" && s.Mode() != 0o600 {
			return fail(1, "the file of the password is open to others")
		}
		w.Env, w.Docker = strings.Fields(string(b)), os.Getenv("DOCKER_SANDBOXES_DOCKER_SIZE")
		w.VMs[name] = &fakeVM{Status: "running", Kit: cmp.Or(w.Kit, args[len(args)-1])}
		writes()
		fmt.Println("✓ Created sandbox " + name)
		return 0
	case "policy":
		if args[1] == "ls" && args[2] == "--json" {
			all := slices.Clone(w.Rules)
			for _, vm := range w.VMs {
				all = append(all, vm.Rules...)
			}
			return answer(map[string]any{"rules": all})
		}
		if args[1] == "ls" {
			vm := w.VMs[args[2]]
			if vm == nil {
				return fail(1, missing(args[2]))
			}
			return answer(map[string]any{"rules": append(vm.Rules, w.Rules...)})
		}
		name := after("--sandbox")
		w.VMs[name].Rules = append(w.VMs[name].Rules, allow(name, args[len(args)-1]))
		writes()
		return 0
	}
	name := args[len(args)-1]
	switch args[0] {
	case "inspect":
		name = args[1]
	case "exec":
		name = args[slices.Index(args, "--")-1]
	}
	vm := w.VMs[name]
	if vm == nil {
		return fail(map[bool]int{true: 125, false: 1}[args[0] == "exec"], missing(name))
	}
	switch args[0] {
	case "inspect":
		_, digest, _ := strings.Cut(vm.Kit, "@")
		scope := "global"
		if len(vm.Rules) > 0 {
			scope = "sandbox"
		}
		i := map[string]any{"id": "0-3", "created_at": "2026-12-26T09:18:46+01:00", "name": name, "agent": "shell", "kits": []any{vm.Kit},
			"state": vm.Status, "created_version": Version, "image": "sandbox-kit-assembled:0", "image_digest": digest, "cpus": 2,
			"memory": "2g", "network": name, "network_policy": map[string]any{"scope": scope}, "proxy": "192.0.2.1:3128", "detached": true,
			"mcp_gateway": true, "mcp_mode": "static", "mcp_servers": []any{}, "runtime_mounts": []any{}, "sessions": 0,
			"daemon_version": Version, "daemon_uptime": "2d", "host_mounts": []any{}, "working_dir": "", "effective_working_dir": "/home/agent/workspace"}
		if w.Digest != "" {
			i["image_digest"] = w.Digest
		}
		for k, v := range vm.More {
			i[k] = v
			if v == "gone" {
				delete(i, k)
			}
		}
		return answer(i)
	case "run":
		vm.Status = "running"
	case "stop":
		vm.Status = "stopped"
	case "rm":
		delete(w.VMs, name)
	case "exec":
		command := args[slices.Index(args, "--")+1:]
		switch command[0] {
		case "cat":
			_, _ = io.Copy(os.Stdout, os.Stdin)
		case "printf":
			for _, a := range command[2:] {
				fmt.Printf("[%s]", a)
			}
		case "false":
			return 1
		default:
			fmt.Fprintf(os.Stderr, "executable file `%s` not found in $PATH: No such file or directory\n", command[0])
			return 127
		}
		return 0
	default:
		return fail(1, "unknown command")
	}
	writes()
	return 0
}
