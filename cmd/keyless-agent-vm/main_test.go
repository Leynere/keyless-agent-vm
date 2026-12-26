package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Setenv(configsVariable, "")
	good, err := os.ReadFile("../../examples/dev.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dev, other := filepath.Join(dir, "dev.yaml"), filepath.Join(dir, "other.yaml")
	for _, p := range []string{dev, other} {
		if err := os.WriteFile(p, good, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The CLI's own settings: another schema, picked by the name of the file. A full path has a drive on Windows.
	example, err := os.ReadFile("../../examples/settings.yaml")
	if err != nil {
		t.Fatal(err)
	}
	settings, wrong := filepath.Join(dir, "settings.yaml"), filepath.Join(t.TempDir(), "settings.yaml")
	for p, b := range map[string]string{
		settings: strings.ReplaceAll(string(example), "/srv", filepath.VolumeName(dir)+"/srv"), wrong: string(good),
	} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		args     []string
		out, err string
	}{
		{[]string{"check", dev}, "dev.yaml: ok", ""},
		{[]string{"check", other, dev}, "dev.yaml: ok", "same name"},
		{[]string{"check", settings}, "settings.yaml: ok", ""},
		{[]string{"check", wrong}, "", "ageRecipient"},
		{[]string{"check", filepath.Join(dir, "none.yaml")}, "", "none.yaml"},
		{[]string{"check"}, "", "usage"},
		{[]string{"create", "dev"}, "", configsVariable},
		{[]string{"create"}, "", "usage"},
		{[]string{serve, "kav-none"}, configsVariable, configsVariable}, // the command that starts it reads its output
		{nil, "", "usage"},
	} {
		var out strings.Builder
		err := run(c.args, &out)
		if (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%v: error %v, want %q", c.args, err, c.err)
		}
		if !strings.Contains(out.String(), c.out) {
			t.Errorf("%v: printed %q, want %q", c.args, out.String(), c.out)
		}
	}
	var out strings.Builder
	if err := run([]string{"version"}, &out); err != nil || strings.TrimSpace(out.String()) == "" {
		t.Errorf("version: %q, %v", out.String(), err)
	}
}
