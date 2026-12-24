package schema

import (
	"encoding/json"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
)

// required holds what each object must have: dropping a key here is a decision, not a slip.
var required = map[string]string{
	"sandbox.schema.json":                 "agents lifetime name resources runtime version",
	"sandbox.schema.json/resources":       "cpus disk memory",
	"sandbox.schema.json/agents":          "",
	"sandbox.schema.json/network":         "",
	"sandbox.schema.json/network/write[]": "host",
	"sandbox.schema.json/identities":      "",
	"agents/claude-code.schema.json":      "",
	"identities/github.schema.json":       "account repos",
	"identities/cloudflare.schema.json":   "access zones",
	"identities/ovh.schema.json":          "access",
	"identities/kubernetes.schema.json":   "access",
	"identities/state.schema.json":        "access",
	"settings.schema.json":                "ageRecipient folders valuesList version",
	"settings.schema.json/folders":        "configs handover inbox quarantine",
}

// TestObjects checks each object of the schemas: closed to unknown keys, with the keys it must have, and every key with
// a rule of its own.
func TestObjects(t *testing.T) {
	seen := map[string]bool{}
	var visit func(at string, n map[string]any)
	visit = func(at string, n map[string]any) {
		if items, ok := n["items"].(map[string]any); ok {
			visit(at+"[]", items)
		}
		props, ok := n["properties"].(map[string]any)
		if !ok {
			if !slices.ContainsFunc([]string{"type", "enum", "const", "$ref"}, func(k string) bool { return n[k] != nil }) {
				t.Errorf("%s: takes anything", at)
			}
			return
		}
		seen[at] = true
		if n["type"] != "object" || n["additionalProperties"] != false {
			t.Errorf("%s: not closed to unknown keys", at)
		}
		var keys []string
		list, _ := n["required"].([]any)
		for _, k := range list {
			keys = append(keys, k.(string))
		}
		slices.Sort(keys)
		if want, ok := required[at]; !ok || strings.Join(keys, " ") != want {
			t.Errorf("%s: requires %v, want %q", at, keys, want)
		}
		for k, v := range props {
			visit(at+"/"+k, v.(map[string]any))
		}
	}
	err := fs.WalkDir(Files, ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := Files.ReadFile(path)
		if err != nil {
			return err
		}
		var n map[string]any
		if err := json.Unmarshal(b, &n); err != nil {
			return err
		}
		visit(path, n)
		defs, _ := n["$defs"].(map[string]any)
		for k, v := range defs {
			visit(path+"#"+k, v.(map[string]any))
		}
		// Every identity but GitHub's only reads.
		if strings.HasPrefix(path, "identities/") && path != "identities/github.schema.json" {
			access, _ := n["properties"].(map[string]any)["access"].(map[string]any)
			if access["const"] != "read" {
				t.Errorf("%s: takes another access than read", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for at := range maps.Keys(required) {
		if !seen[at] {
			t.Errorf("%s: not found", at)
		}
	}
}
