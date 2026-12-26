package proxy

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Refusals that cost nothing do not push the rest out of the log, and are still counted.
func TestRepeated(t *testing.T) {
	var log bytes.Buffer
	p := &Proxy{Config: Config{Log: slog.New(slog.NewTextHandler(&log, nil))}}
	for range 1000 {
		p.repeated("a")
		p.repeated("b")
	}
	if n := strings.Count(log.String(), "\n"); n != 2 {
		t.Errorf("%d lines, not one for each reason", n)
	}
	p.last["a"] = time.Now().Add(-time.Minute)
	p.repeated("a")
	if !strings.HasSuffix(log.String(), "why=a not_logged_before=999\n") {
		t.Errorf("the others are not counted:\n%s", log.String())
	}
	log.Reset()
	p.last["a"] = time.Now().Add(-time.Minute)
	p.repeated("a")
	if !strings.HasSuffix(log.String(), "not_logged_before=0\n") {
		t.Errorf("counted twice:\n%s", log.String())
	}
}
