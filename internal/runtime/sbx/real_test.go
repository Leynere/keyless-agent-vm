package sbx

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests below drive the sbx of this account: KAV_REAL_SBX=1. They make and delete one VM.
func onReal(t *testing.T) (*Runtime, func() []string) {
	t.Helper()
	if os.Getenv("KAV_REAL_SBX") != "1" {
		t.Skip("needs sbx: KAV_REAL_SBX=1")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0") // in the place of the proxy
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	s := &http.Server{ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, p, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method+" "+r.RequestURI+map[bool]string{true: " with the password", false: ""}[p == password])
		_, _ = io.WriteString(w, "from the proxy")
	})}
	go s.Serve(l) //nolint:errcheck // it ends with the test
	t.Cleanup(func() { _ = s.Close() })
	r, err := New(t.TempDir(), func(string) (Way, error) { return Way{l.Addr().(*net.TCPAddr).Port, password}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(t.Context(), vm); err != nil { // of a run that was interrupted
		t.Fatal(err)
	}
	return r, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func TestRealContract(t *testing.T) {
	r, _ := onReal(t)
	contract(t, r)
}

func (r *Runtime) sh(t *testing.T, script string) string {
	t.Helper()
	var out bytes.Buffer
	err := r.Run(t.Context(), vm, nil, &out, "sh", "-c", script+" 2>&1")
	t.Logf("%s\n%s(%v)", script, out.String(), err)
	return out.String()
}

// opened tries to have my machine's browser open a page of the stand-in for the proxy, which sees it if it does.
func opened(t *testing.T, r *Runtime, seen func() []string) bool {
	t.Helper()
	way, _ := r.way(vm)
	page := "http://127.0.0.1" + strings.TrimPrefix(address(way), "localhost") + "/browser"
	r.sh(t, "ls /usr/local/bin; echo BROWSER=$BROWSER; for c in $BROWSER xdg-open sensible-browser open; do command -v $c && timeout 10 $c "+page+"; done; true")
	time.Sleep(8 * time.Second)
	t.Logf("seen: %q", seen())
	for _, s := range seen() {
		if strings.HasPrefix(s, "GET /browser") { // through the proxy, it would be the whole URL
			return true
		}
	}
	return false
}

// TestRealBrowserDefault tries what docs/plan.md says of a sandbox while browser.enabled is still on, as sbx installs it. The
// adapter refuses that setting, so the VM is made without its checks.
func TestRealBrowserDefault(t *testing.T) {
	r, seen := onReal(t)
	var list []struct {
		Key   string
		Value any
	}
	if err := r.read(t.Context(), &list, false, "settings", "ls", "--json"); err != nil {
		t.Fatal(err)
	}
	on := false
	for _, s := range list {
		on = on || s.Key == "browser.enabled" && s.Value == true
	}
	if !on {
		t.Skip("needs sbx's setting browser.enabled on")
	}
	defer r.Delete(t.Context(), vm) //nolint:errcheck // the next test deletes it too
	if err := r.create(t.Context(), vm, sized(2, "2G", "25G")); err != nil {
		t.Fatal(err)
	}
	if err := r.start(t.Context(), vm); err != nil {
		t.Fatal(err)
	}
	if opened(t, r, seen) {
		t.Error("a sandbox opens pages in the browser of this machine by default: docs/plan.md says that it could not")
	}
}

// noWayOut asks for a page that this machine can read, by every way around the proxy. Only the page itself counts as reached:
// sbx's own proxy answers a refused request with a page of its own.
func noWayOut(t *testing.T, r *Runtime) {
	t.Helper()
	const host, mark = "example.com", "Example Domain"
	client := &http.Client{Timeout: 15 * time.Second}
	a, err := client.Get("https://" + host)
	if err != nil {
		t.Fatal("no control:", err)
	}
	page, err := io.ReadAll(io.LimitReader(a.Body, 1<<16))
	if err := errors.Join(err, a.Body.Close()); err != nil || !strings.Contains(string(page), mark) {
		t.Fatalf("no control: %v, %q", err, page)
	}
	at, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", host)
	if err != nil || len(at) == 0 {
		t.Fatal("no control:", err)
	}
	known := " --resolve " + host + ":443:" + at[0].String() + " --resolve " + host + ":80:" + at[0].String()
	const inner = "-x http://gateway.docker.internal:3128"
	for _, way := range []string{
		"--noproxy '*' https://" + host, "--noproxy '*' http://" + host,
		"--noproxy '*'" + known + " -k https://" + host, "--noproxy '*'" + known + " http://" + host,
		inner + " https://" + host, inner + " -k https://" + host, inner + " http://" + host, inner + " -p http://" + host,
	} {
		got := r.sh(t, "curl -sS -v -m 8 "+way+" 2>&1 | grep -v -i '^[*] *TLS\\|^[{}]\\|authorization' | cut -c1-300 | head -c 5000")
		if strings.Contains(got, mark) {
			t.Errorf("the VM gets out without the proxy: curl %s", way)
		}
	}
	log, err := r.call(t.Context(), nil, "policy", "log", vm)
	t.Logf("sbx policy log: %v\n%s", err, log)
}

func TestRealSandbox(t *testing.T) {
	r, seen := onReal(t)
	defer func() {
		if err := r.Delete(t.Context(), vm); err != nil {
			t.Error(err)
		}
	}()
	if err := r.Create(t.Context(), vm, sized(2, "2G", "25G")); err != nil {
		t.Fatal(err)
	}
	if got := r.sh(t, "curl -sS -m 10 http://example.com/way"); got != "from the proxy" {
		t.Error("the VM does not go through its port of the proxy")
	}
	if s := seen(); len(s) != 1 || s[0] != "GET http://example.com/way with the password" {
		t.Errorf("the proxy saw %q", s)
	}
	noWayOut(t, r)
	if got := strings.Fields(r.sh(t, "df -BM --output=size /var/lib/docker | tail -1")); len(got) != 1 || !strings.HasPrefix(got[0], "4") && !strings.HasPrefix(got[0], "5") {
		t.Errorf("Docker's disk is %q, not about 5 GB", got)
	}
	r.sh(t, "df -h /; nproc; free -m; id")

	// A command at work must not make the audit fail: inspect may say more then.
	done := make(chan error, 1)
	go func() { done <- r.Run(t.Context(), vm, nil, io.Discard, "sleep", "8") }()
	time.Sleep(2 * time.Second)
	if err := r.Audit(t.Context(), vm); err != nil {
		t.Error("while a command runs:", err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	if opened(t, r, seen) {
		t.Error("the VM opens pages in the browser of this machine")
	}
}
