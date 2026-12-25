package disk

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// On Windows, a file that is being read cannot be replaced: it only takes a moment.
func TestReplaceWhileRead(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "a.new"), filepath.Join(dir, "a")
	for _, p := range []string{from, to} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(to)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { _ = f.Close() })
	if err := Replace(from, to); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(to); err != nil || string(b) != from {
		t.Errorf("%q, %v", b, err)
	}
}

func TestRetryGivesUp(t *testing.T) {
	calls, wrong := 0, errors.New("wrong")
	if err := Retry(func() error { calls++; return wrong }); !errors.Is(err, wrong) || calls != 1 {
		t.Errorf("%v after %d calls", err, calls)
	}
}
