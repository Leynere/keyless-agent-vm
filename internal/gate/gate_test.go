package gate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/proxy"
	"github.com/Leynere/keyless-agent-vm/internal/values"
	"github.com/Leynere/keyless-agent-vm/internal/vault"
)

const (
	vm        = "kav-test-0a1b2c3d"
	forbidden = "zone-of-tests"
)

// home is my public address, for the tests.
var home = netip.AddrFrom4([4]byte{192, 0, 2, 1})

func forbiddenList() (*values.List, error) { return values.Parse(strings.NewReader(forbidden + "\n")) }

var dev = &config.Sandbox{Agents: config.Agents{ClaudeCode: &config.ClaudeCode{}}, Network: config.Network{Mode: "restricted", Unreadable: "refuse"}}

// The test binary is also the process of a proxy.
func TestMain(m *testing.M) {
	keyring.MockInit()
	dir := os.Getenv("KAV_GATE")
	if dir == "" {
		os.Exit(m.Run())
	}
	err := func() error {
		if err := keyring.Set("keyless-agent-vm", vm, os.Getenv("KAV_KEY")); err != nil {
			return err
		}
		list, err := forbiddenList()
		if err != nil {
			return err
		}
		s := &Server{Dir: dir, VM: vm, Values: list, Public: func(ctx context.Context) ([]netip.Addr, error) {
			if os.Getenv("KAV_LOST") != "" {
				return nil, errors.New("no network")
			}
			if path := os.Getenv("KAV_SLOW"); path != "" { // it says that it looks, and never finds
				_ = os.WriteFile(path, nil, 0o600)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return []netip.Addr{home}, nil
		}}
		return s.Serve(context.Background(), func() error {
			if os.Getenv("KAV_CRASH") != "" {
				log.Print("a server's words") // as net/http does
				time.AfterFunc(50*time.Millisecond, func() { panic("a bug of the tests") })
			}
			_, err := fmt.Println(Ready)
			return errors.Join(err, os.Stdout.Close())
		})
	}()
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func made(t *testing.T) *Gate {
	t.Helper()
	dir, err := os.MkdirTemp("", "kav") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	g := &Gate{Dir: dir, Command: func(string) *exec.Cmd {
		key, err := keyring.Get("keyless-agent-vm", vm)
		if err != nil {
			t.Error(err)
		}
		return &exec.Cmd{Path: os.Args[0], Env: append(os.Environ(), "KAV_GATE="+dir, "KAV_KEY="+key)}
	}}
	t.Cleanup(func() {
		if err := errors.Join(g.Delete(context.Background(), vm), os.RemoveAll(dir)); err != nil {
			t.Error(err)
		}
	})
	if err := g.Make(vm, "test"); err != nil {
		t.Fatal(err)
	}
	return g
}

// inside is a client in the VM.
func inside(t *testing.T, g *Gate, password string) *http.Client {
	t.Helper()
	w, err := g.Way(vm)
	if err != nil {
		t.Fatal(err)
	}
	if password == "" {
		password = w.Password
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(w.Cert) {
		t.Fatal("no certificate")
	}
	through := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", w.Port), User: url.UserPassword("kav", password)}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(through), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}}
}

func sending(client *http.Client) func(url, header string) error {
	return func(url, header string) error {
		r, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		if name, value, ok := strings.Cut(header, ": "); ok {
			r.Header.Set(name, value)
		}
		a, err := client.Do(r)
		if err != nil {
			return err
		}
		defer a.Body.Close() //nolint:errcheck // only read
		if a.StatusCode >= 300 {
			b, _ := io.ReadAll(a.Body)
			return fmt.Errorf("%d %s", a.StatusCode, b)
		}
		return nil
	}
}

func TestLife(t *testing.T) {
	g, ctx := made(t), t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Up(ctx, vm); !errors.Is(err, errAbsent) {
		t.Errorf("before its start: %v", err)
	}
	must(g.Stop(ctx, vm)) // one that does not run
	short, end := context.WithCancel(ctx)
	must(g.Start(short, vm, dev))
	end() // the command ends, the proxy stays
	must(g.Up(ctx, vm))
	client := inside(t, g, "")
	must(g.Test(ctx, vm, sending(client)))
	before, err := g.Way(vm)
	must(err)

	if err := g.Test(ctx, vm, func(string, string) error { return nil }); err == nil {
		t.Error("the test passes though nothing came through the proxy")
	}
	if err := g.Test(ctx, vm, func(url, _ string) error { _ = sending(client)(url, "X-Self-Test: another"); return nil }); err == nil {
		t.Error("the test passes with another value")
	}
	if err := sending(inside(t, g, strings.Repeat("x", 52)))("http://example.com", ""); err == nil || !strings.Contains(err.Error(), "407") {
		t.Errorf("without the password: %v", err)
	}
	for _, path := range []string{"/status", "/resume", "/stop"} { // what the VM reaches is not what the commands speak to
		if err := sending(client)(fmt.Sprintf("http://127.0.0.1:%d%s", before.Port, path), ""); err == nil {
			t.Errorf("the VM reaches %s", path)
		}
	}
	must(g.Up(ctx, vm))

	must(g.Start(ctx, vm, nil)) // again, with the same config
	after, err := g.Way(vm)
	must(err)
	if after.Port != before.Port || after.Password != before.Password || string(after.Cert) != string(before.Cert) {
		t.Error("the way of the VM changed")
	}
	must(g.Test(ctx, vm, sending(client)))
	if err := g.Make(vm, "test"); err == nil {
		t.Error("made twice")
	}
	if len(g.Logs(vm)) != 1 {
		t.Errorf("logs: %q", g.Logs(vm))
	}
	b, err := os.ReadFile(g.Logs(vm)[0])
	must(err)
	if strings.Contains(string(b), before.Password) || strings.Count(string(b), "started") != 2 {
		t.Errorf("%s", b)
	}
	must(g.Stop(ctx, vm))
	if err := g.Up(ctx, vm); !errors.Is(err, errAbsent) {
		t.Errorf("after its stop: %v", err)
	}
	must(g.Delete(ctx, vm))
	must(g.Delete(ctx, vm))
	if err := g.Start(ctx, vm, nil); !errors.Is(err, vault.ErrNone) {
		t.Errorf("started once deleted: %v", err)
	}
	if left, _ := os.ReadDir(g.Dir); len(left) > 0 {
		t.Errorf("left: %v", left)
	}
	if _, err := g.Way(vm); err == nil {
		t.Error("the vault is still there")
	}
}

func TestStopLastsUntilResume(t *testing.T) {
	g, ctx := made(t), t.Context()
	if err := g.Start(ctx, vm, dev); err != nil {
		t.Fatal(err)
	}
	client := inside(t, g, "")
	if err := sending(client)("http://example.com/?q="+forbidden, ""); err == nil {
		t.Fatal("a forbidden value left")
	}
	for range 2 {
		if err := g.Up(ctx, vm); !errors.Is(err, ErrStopped) || !strings.Contains(err.Error(), "line 1 of") || strings.Contains(err.Error(), `in ""`) {
			t.Errorf("up: %v", err)
		}
		if err := g.Test(ctx, vm, sending(client)); !errors.Is(err, ErrStopped) || !strings.Contains(err.Error(), "line 1 of") {
			t.Errorf("test: %v", err)
		}
		if err := g.Start(ctx, vm, dev); err != nil { // the stop outlives the process
			t.Fatal(err)
		}
		if err := g.tell(ctx, vm, "/expect?value=v"); err != nil {
			t.Fatal(err)
		}
		if err := sending(client)("https://"+proxy.TestHost, "X-Self-Test: v"); err == nil {
			t.Error("a proxy started again lets the traffic through")
		}
	}
	if err := g.Resume(ctx, vm); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(g.Up(ctx, vm), g.Test(ctx, vm, sending(client)), g.Start(ctx, vm, dev), g.Up(ctx, vm)); err != nil {
		t.Error("after resume:", err)
	}
	b, err := os.ReadFile(g.Logs(vm)[0])
	if err != nil || strings.Contains(string(b), forbidden) || !strings.Contains(string(b), `"line_of_the_list":1`) {
		t.Errorf("%s (%v)", b, err)
	}
}

func TestStartSaysWhy(t *testing.T) {
	g, ctx := made(t), t.Context()
	t.Setenv("KAV_LOST", "1")
	if err := g.Start(ctx, vm, dev); err == nil || !strings.Contains(err.Error(), "no network") {
		t.Errorf("without a public address: %v", err)
	}
	t.Setenv("KAV_LOST", "")
	w, err := g.Way(vm)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", w.Port))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Start(ctx, vm, dev); err == nil || !strings.Contains(err.Error(), "port is taken") {
		t.Errorf("with its port taken: %v", err)
	}
	if err := errors.Join(l.Close(), g.Start(ctx, vm, dev)); err != nil {
		t.Error(err)
	}
}

// A proxy that dies of a bug, once nobody listens to it anymore, leaves why.
func TestCrash(t *testing.T) {
	g, ctx := made(t), t.Context()
	t.Setenv("KAV_CRASH", "1")
	if err := g.Start(ctx, vm, dev); err != nil {
		t.Fatal(err)
	}
	says := func() bool {
		all := g.Logs(vm)
		b, err := os.ReadFile(all[len(all)-1])
		return err == nil && strings.Contains(string(b), "a bug of the tests")
	}
	until(t, "the trace", says)
	if b, err := os.ReadFile(filepath.Join(g.Dir, vm+crashSuffix)); err != nil || strings.Contains(string(b), "a server's words") {
		t.Error("more than the crash is in its file:", err)
	}
	until(t, "its end", func() bool { return errors.Is(g.Up(ctx, vm), errAbsent) })
	t.Setenv("KAV_CRASH", "")
	if err := errors.Join(g.Start(ctx, vm, dev), g.Up(ctx, vm)); err != nil || !says() {
		t.Error("the trace is gone with the next start, or it does not start:", err)
	}
	path := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(path, make([]byte, maxCrash+1), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openCrash(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // a test's
	if info, err := f.Stat(); err != nil || info.Size() != 0 {
		t.Error("it grows for good:", err)
	}
}

var signedCode = claudecode.Code{Given: "given", Real: "real", State: "state", Verifier: "verifier"}

// login is an agent's, seen from the control socket.
type login struct {
	mu    sync.Mutex
	calls string
	slow  time.Duration // to close
}

func (l *login) add(call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls += call
}

func (l *login) OpenSignIn(c claudecode.Code) {
	if c != signedCode {
		l.add("with another code ")
	}
	l.add("open ")
}

func (l *login) CloseSignIn()   { time.Sleep(l.slow); l.add("close ") }
func (l *login) SignedIn() bool { return l.is("open close ") }
func (l *login) Finish()        { l.add("finish "); time.Sleep(l.slow); l.add("finished ") }

func (l *login) is(calls string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls == calls
}

func until(t *testing.T, what string, done func() bool) {
	t.Helper()
	for range 500 {
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not in time:", what)
}

// TestObeysItsConfig looks at what a config changes, without a server to reach: a refusal comes first, or a failure to connect.
func TestObeysItsConfig(t *testing.T) {
	g, ctx := made(t), t.Context()
	if err := g.Start(ctx, vm, nil); err == nil {
		t.Error("started with no config")
	}
	post := func() string {
		r, err := http.NewRequest(http.MethodPost, "http://nowhere.invalid/x", strings.NewReader("a"))
		if err != nil {
			t.Fatal(err)
		}
		a, err := inside(t, g, "").Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Body.Close() //nolint:errcheck // only read
		return a.Status
	}
	open := *dev
	open.Network.Mode = "open"
	for _, c := range []struct {
		config *config.Sandbox
		status string
	}{{dev, "403 Forbidden"}, {&open, "502 Bad Gateway"}, {nil, "502 Bad Gateway"}, {dev, "403 Forbidden"}} {
		if err := g.Start(ctx, vm, c.config); err != nil {
			t.Fatal(err)
		}
		if got := post(); got != c.status {
			t.Errorf("a write off the list: %s, not %s", got, c.status)
		}
	}
}

// controlled serves the commands of a proxy that does not run.
func controlled(t *testing.T, ctx context.Context, agent signer, limit time.Duration) *Gate { //nolint:revive // the test comes first
	t.Helper()
	g := made(t)
	kept, err := openState(g.Dir, vm)
	if err != nil {
		t.Fatal(err)
	}
	l, err := listen(socket(g.Dir, vm))
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{ReadHeaderTimeout: time.Second, Handler: control(ctx, &proxy.Proxy{}, agent, kept, func() {}, limit)}
	go s.Serve(l) //nolint:errcheck // it ends with the test
	t.Cleanup(func() {
		if err := errors.Join(s.Close(), kept.f.Close()); err != nil {
			t.Error(err)
		}
	})
	return g
}

func TestSignIn(t *testing.T) {
	agent, failed := &login{}, errors.New("left")
	g := controlled(t, t.Context(), agent, time.Minute)
	err := g.SignIn(t.Context(), vm, signedCode, func() error {
		if !agent.is("open ") {
			t.Errorf("during the sign-in: %v", agent.calls)
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Error(err)
	}
	until(t, "the end of the sign-in", func() bool { in, err := g.SignedIn(t.Context(), vm); return in && err == nil })
}

// A create that was killed first of all has made no folder, and its destroy still goes to its end.
func TestNoFolder(t *testing.T) {
	g := &Gate{Dir: filepath.Join(t.TempDir(), "none")}
	ctx, end := context.WithTimeout(t.Context(), 5*time.Second)
	defer end()
	if err := g.Stop(ctx, vm); err != nil {
		t.Error(err)
	}
}

// Something else than a code opens nothing.
type closer func() error

func (c closer) Close() error { return c() }

// A stop is over once the socket is gone: the login's last renewal comes before, and the sandbox's connections before it.
func TestFinish(t *testing.T) {
	agent := &login{slow: 200 * time.Millisecond}
	l, err := listen(filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	h := &http.Server{ReadHeaderTimeout: time.Second}
	ended := make(chan error, 1)
	go func() { ended <- h.Serve(l) }()
	failed := errors.New("one that the proxy gives")
	done := make(chan error, 1)
	go func() {
		done <- finish(t.Context(), closer(func() error { agent.add("closed "); return failed }), agent, h)
	}()
	until(t, "the wait", func() bool { return agent.is("closed finish ") })
	c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", l.Addr().String())
	if err != nil {
		t.Fatal("the socket is gone before the login's end:", err)
	}
	_ = c.Close()
	if err := <-done; !errors.Is(err, failed) || !agent.is("closed finish finished ") {
		t.Errorf("%v, %q", err, agent.calls)
	}
	if err := <-ended; !errors.Is(err, http.ErrServerClosed) {
		t.Error(err)
	}
	if err := finish(t.Context(), closer(func() error { return nil }), nil, &http.Server{ReadHeaderTimeout: time.Second}); err != nil {
		t.Error("with no agent:", err)
	}
	if stopping <= claudecode.AnswerTime+5*time.Second {
		t.Error("a stop gives up before the renewal")
	}
}

func TestSignInWithNoCode(t *testing.T) {
	agent := &login{}
	g := controlled(t, t.Context(), agent, time.Minute)
	for _, body := range []string{"", "{}", `{"given":"x"}`, `{"real":"x"}`, "x"} {
		if a, err := g.call(t.Context(), vm, http.MethodPost, "/sign-in", strings.NewReader(body)); err == nil || !strings.Contains(err.Error(), "cannot be read") {
			t.Errorf("%q: %v", body, err)
			_ = a.Body.Close()
		}
	}
	if !agent.is("") {
		t.Error("opened")
	}
}

func TestSignInWithNoAgent(t *testing.T) {
	g := controlled(t, t.Context(), nil, time.Minute)
	if err := g.SignIn(t.Context(), vm, signedCode, func() error { t.Error("it begins"); return nil }); err == nil || !strings.Contains(err.Error(), "no agent") {
		t.Error(err)
	}
	if in, err := g.SignedIn(t.Context(), vm); in || err != nil {
		t.Error(in, err)
	}
}

// A sign-in that nobody waits for anymore would let an agent sign the sandbox in to somebody else's account.
func TestSignInEnds(t *testing.T) {
	short, end := context.WithCancel(t.Context())
	for what, c := range map[string]struct {
		server context.Context
		limit  time.Duration
		end    func(command context.CancelFunc)
	}{
		"the command is killed": {t.Context(), time.Minute, func(kill context.CancelFunc) { kill() }},
		"the proxy stops":       {short, time.Minute, func(context.CancelFunc) { end() }},
		"it lasts too long":     {t.Context(), 100 * time.Millisecond, func(context.CancelFunc) {}},
	} {
		t.Run(what, func(t *testing.T) {
			agent := &login{}
			g := controlled(t, c.server, agent, c.limit)
			ctx, kill := context.WithCancel(t.Context())
			defer kill()
			_ = g.SignIn(ctx, vm, signedCode, func() error {
				c.end(kill)
				until(t, "the end of the sign-in", func() bool { return agent.is("open close ") })
				return nil
			})
		})
	}

	// The end of one does not close the next one.
	agent := &login{slow: 10 * time.Millisecond}
	g := controlled(t, t.Context(), agent, time.Minute)
	for range 20 {
		if err := g.SignIn(t.Context(), vm, signedCode, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	until(t, "the end of them all", func() bool { return agent.is(strings.Repeat("open close ", 20)) })
}

// While the proxy may run, nothing that is needed to stop it is deleted.
func TestDeleteOfOneThatDoesNotStop(t *testing.T) {
	g := controlled(t, t.Context(), nil, time.Minute) // its /stop does nothing
	ctx, end := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer end()
	if err := g.Delete(ctx, vm); err == nil {
		t.Error("deleted")
	}
	if _, err := g.Way(vm); err != nil {
		t.Error("the vault is gone:", err)
	}
	if err := g.Up(t.Context(), vm); err != nil {
		t.Error("nobody can speak to it anymore:", err)
	}
}

// An error that says nothing of the process is not its absence.
func TestAbsent(t *testing.T) {
	g := made(t)
	ctx, end := context.WithCancel(t.Context())
	end()
	if err := g.Stop(ctx, vm); err == nil {
		t.Error("a stop that asked nothing passes")
	}
	long := &Gate{Dir: filepath.Join(g.Dir, strings.Repeat("x", 200))} // no socket has such a path
	if err := os.Mkdir(long.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	short, over := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer over()
	if err := long.Stop(short, vm); err == nil {
		t.Error("a stop that could not ask passes")
	}
	l, err := net.Listen("unix", socket(g.Dir, vm))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false) // as when the process is killed
	if err := errors.Join(l.Close(), g.Stop(t.Context(), vm)); err != nil {
		t.Error("one that was killed:", err)
	}
}

// The command that starts a proxy is killed while the proxy looks my address up: destroy finds it.
func TestDeleteDuringStart(t *testing.T) {
	g, ctx := made(t), t.Context()
	if err := errors.Join(g.Start(ctx, vm, dev), g.Stop(ctx, vm)); err != nil { // for it to have a config
		t.Fatal(err)
	}
	looks := filepath.Join(t.TempDir(), "looks")
	t.Setenv("KAV_SLOW", looks)
	p := g.Command(vm)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	until(t, "the look", func() bool { _, err := os.Lstat(looks); return err == nil })
	ended := make(chan struct{})
	go func() { _ = p.Wait(); close(ended) }()
	if err := g.Delete(ctx, vm); err != nil {
		t.Error(err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Errorf("the process goes on (%v)", p.Process.Kill())
	}
}

// A sandbox whose proxy nothing could speak to could not be destroyed.
func TestLongPath(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	dir = filepath.Join(dir, strings.Repeat("x", max(1, maxSocket-len(socket(dir, vm))-1)))
	g := &Gate{Dir: dir}
	if len(socket(dir, vm)) < maxSocket {
		t.Fatalf("not long enough: %d", len(socket(dir, vm)))
	}
	if err := g.Make(vm, "test"); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Error(err)
	}
	if _, err := vault.Open(dir, vm); !errors.Is(err, vault.ErrNone) {
		t.Error("its vault is made:", err)
	}
}

// serving runs a proxy in this process.
func serving(t *testing.T, g *Gate, s *Server, ready func() error) <-chan error {
	t.Helper()
	v, err := vault.Open(g.Dir, vm)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(configSecret, []byte(`{"network":{"mode":"restricted"}}`)); err != nil {
		t.Fatal(err)
	}
	list, err := forbiddenList()
	if err != nil {
		t.Fatal(err)
	}
	s.Dir, s.VM, s.Values = g.Dir, vm, list
	ended := make(chan error, 1)
	go func() { ended <- s.Serve(context.WithoutCancel(t.Context()), ready) }()
	return ended
}

func TestServeEnds(t *testing.T) {
	found := func(context.Context) ([]netip.Addr, error) { return []netip.Addr{home}, nil }
	lost := func(looks chan<- struct{}) func(context.Context) ([]netip.Addr, error) { // it says that it looks, and never finds
		return func(ctx context.Context) ([]netip.Addr, error) {
			close(looks)
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	end := func(t *testing.T, ended <-chan error) error {
		t.Helper()
		select {
		case err := <-ended:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("it goes on")
			return nil
		}
	}
	t.Run("nobody waits for it", func(t *testing.T) {
		g, gone := made(t), errors.New("gone")
		if err := end(t, serving(t, g, &Server{Public: found}, func() error { return gone })); !errors.Is(err, gone) {
			t.Error(err)
		}
		if b, err := os.ReadFile(g.Logs(vm)[0]); err != nil || !strings.Contains(string(b), `"msg":"ended","why":"the command that started this proxy is gone`) {
			t.Errorf("its log does not say why: %s (%v)", b, err)
		}
	})
	t.Run("destroyed before a stop could find it", func(t *testing.T) {
		g := made(t)
		ended := serving(t, g, &Server{bound: func() {
			if err := vault.Delete("", vm); err != nil { // the key only: the files are open here
				t.Error(err)
			}
		}, Public: found}, func() error { t.Error("ready"); return nil })
		if err := end(t, ended); !errors.Is(err, vault.ErrNone) {
			t.Error(err)
		}
	})
	t.Run("it comes between the stop and the end of the vault", func(t *testing.T) {
		g, looks := made(t), make(chan struct{})
		var ended <-chan error
		g.between = func() {
			ended = serving(t, g, &Server{Public: lost(looks)}, func() error { t.Error("ready"); return nil })
			<-looks
		}
		_ = g.Delete(t.Context(), vm) // Windows keeps the files that the process has open: a second one deletes them
		if err := end(t, ended); err != nil {
			t.Error(err)
		}
		g.between = nil
		if err := g.Delete(t.Context(), vm); err != nil {
			t.Error(err)
		}
	})
	t.Run("destroyed while it looks", func(t *testing.T) {
		g, looks := made(t), make(chan struct{})
		ended := serving(t, g, &Server{Public: lost(looks)}, func() error { t.Error("ready"); return nil })
		<-looks
		if err := g.Delete(t.Context(), vm); err != nil {
			t.Error(err)
		}
		if err := end(t, ended); err != nil {
			t.Error(err)
		}
	})
	t.Run("its address is looked up again", func(t *testing.T) {
		g, looks, ready := made(t), make(chan struct{}, 100), make(chan struct{})
		ended := serving(t, g, &Server{tick: time.Millisecond, age: time.Millisecond, Public: func(context.Context) ([]netip.Addr, error) {
			select {
			case looks <- struct{}{}:
			default:
			}
			return []netip.Addr{home}, nil
		}}, func() error { close(ready); return nil })
		<-ready
		until(t, "a second look", func() bool { return len(looks) > 1 })
		if err := errors.Join(g.Stop(t.Context(), vm), end(t, ended)); err != nil {
			t.Error(err)
		}
	})
}

func TestSettings(t *testing.T) {
	mine := netip.AddrFrom4([4]byte{8, 8, 8, 8})
	s := &side{public: []netip.Addr{mine}, read: time.Now()}
	all := map[string]*proxy.Rule{"a.example": {}}
	kept, err := openState(t.TempDir(), vm)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.f.Close() //nolint:errcheck // a test's
	for _, c := range []struct {
		network          config.Network
		unreadable, open bool
	}{
		{config.Network{Mode: "restricted", Unreadable: "refuse"}, false, false},
		{config.Network{Mode: "open", Unreadable: "allow"}, true, true},
		{config.Network{}, false, false},
	} {
		got := settings(orders{Network: c.network}, nil, s, all, kept, slog.New(slog.DiscardHandler))
		if got.Unreadable != c.unreadable || got.Open != c.open || !got.Stopped || got.Rules["a.example"] == nil || got.Side().Refused(mine) == nil {
			t.Errorf("%+v: %+v", c.network, got)
		}
	}
}

// Whatever the file of the state holds, only a clear yes opens the proxy.
func TestState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, vm+stateSuffix)
	look := func() note {
		t.Helper()
		s, err := openState(dir, vm)
		if err != nil {
			t.Fatal(err)
		}
		n := s.read()
		if err := s.f.Close(); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if look().Open {
		t.Error("open with no file")
	}
	for _, b := range []string{"", "{", `{"open":tru`, `{"open":true} ` + strings.Repeat(" ", 5000), `{"line":1,"where":"x"}`} {
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		if look().Open {
			t.Errorf("open with %.20q", b)
		}
	}
	if err := newState(dir, vm); err != nil || !look().Open {
		t.Error("a new one is closed:", err)
	}
	s, err := openState(dir, vm)
	if err != nil {
		t.Fatal(err)
	}
	conf := settings(orders{}, nil, &side{}, nil, s, slog.New(slog.DiscardHandler))
	if conf.Stopped {
		t.Error("stopped when it is open")
	}
	conf.OnStop(&values.Found{Line: 3, Where: "the URL"})
	if n := look(); n != (note{Line: 3, Where: "the URL"}) {
		t.Errorf("%+v", n)
	}
	if err := s.f.Close(); err != nil {
		t.Fatal(err)
	}
}

// The disk may have refused the stop: the proxy's own word counts.
func TestStoppedInMemoryOnly(t *testing.T) {
	g := made(t)
	kept, err := openState(g.Dir, vm)
	if err != nil || !kept.read().Open {
		t.Fatal("not open", err)
	}
	defer kept.f.Close() //nolint:errcheck // a test's
	cert, key, err := proxy.NewAuthority("test")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := proxy.LoadAuthority(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	list, err := forbiddenList()
	if err != nil {
		t.Fatal(err)
	}
	conf := settings(orders{}, list, &side{}, map[string]*proxy.Rule{}, kept, slog.New(slog.DiscardHandler))
	conf.Password, conf.Authority, conf.Stopped = strings.Repeat("x", 32), authority, true
	p, err := proxy.New(conf)
	if err != nil {
		t.Fatal(err)
	}
	says := func(p *proxy.Proxy, want string) {
		t.Helper()
		a := httptest.NewRecorder()
		control(t.Context(), p, nil, kept, func() {}, time.Minute).ServeHTTP(a, httptest.NewRequest(http.MethodGet, "/status", nil))
		if !strings.Contains(a.Body.String(), want) {
			t.Error(a.Body)
		}
	}
	says(p, `"stopped":true,"line":0,"where":"","ending":false`)
	_ = p.Close()
	says(p, `"stopped":true,"line":0,"where":"","ending":true`)
	conf.Stopped = false
	if p, err = proxy.New(conf); err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
	says(p, `"stopped":false,"line":0,"where":"","ending":true`)
}

// A proxy that only ends has seen no forbidden value, and there is nothing to resume.
func TestUpWhileEnding(t *testing.T) {
	ctx, end := context.WithCancel(t.Context())
	g := controlled(t, ctx, &login{}, time.Minute)
	if err := g.Up(t.Context(), vm); err != nil {
		t.Error(err)
	}
	end()
	if err := g.Up(t.Context(), vm); !errors.Is(err, errEnding) {
		t.Errorf("up: %v", err)
	}
	if err := g.Test(t.Context(), vm, func(string, string) error { return errors.New("cut") }); !errors.Is(err, errEnding) {
		t.Errorf("test: %v", err)
	}
}

// The agent's rules, and not only those of the config, are in the process.
func TestAgentRules(t *testing.T) {
	g := made(t)
	if err := g.Start(t.Context(), vm, dev); err != nil {
		t.Fatal(err)
	}
	if err := sending(inside(t, g, ""))("https://api.anthropic.com/v1/files", ""); err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "not on the list") {
		t.Error(err)
	}
}

func TestOwnPasswords(t *testing.T) {
	g := made(t)
	const other = "kav-test-4e5f6071"
	if err := g.Make(other, "test"); err != nil {
		t.Fatal(err)
	}
	a, err := g.Way(vm)
	b, wrong := g.Way(other)
	if err := errors.Join(err, wrong, g.Delete(t.Context(), other)); err != nil {
		t.Fatal(err)
	}
	if a.Password == b.Password || len(a.Password) < 50 {
		t.Error("two sandboxes have the same password, or a short one")
	}
}

// Only my own account reads what is kept for a proxy, or speaks to it.
func TestModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the folder's own permissions decide there")
	}
	g := made(t)
	if err := g.Start(t.Context(), vm, dev); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(g.Dir)
	if err != nil || len(files) < 5 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if i, err := f.Info(); err != nil || i.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v (%v)", f.Name(), i.Mode(), err)
		}
	}
}

type refusing struct{ asked []string }

func (r *refusing) RoundTrip(q *http.Request) (*http.Response, error) {
	r.asked = append(r.asked, q.URL.Path)
	body := strings.NewReader(`{"error":"invalid_grant"}`)
	return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: io.NopCloser(body), Request: q}, nil
}

func TestLogout(t *testing.T) {
	g, ctx, anthropic := made(t), t.Context(), &refusing{}
	client := &http.Client{Transport: anthropic}
	if err := g.Start(ctx, vm, dev); err != nil {
		t.Fatal(err)
	}
	if err := g.Logout(ctx, vm, client); err != nil || len(anthropic.asked) != 0 {
		t.Errorf("with no login: %v, %v", err, anthropic.asked)
	}
	if err := g.Up(ctx, vm); !errors.Is(err, errAbsent) {
		t.Errorf("the proxy runs during the logout, and could renew the login: %v", err)
	}
	v, err := vault.Open(g.Dir, vm)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(claudeSecret, []byte(`{"access":"a","refresh":"r","client":"c"}`)); err != nil {
		t.Fatal(err)
	}
	if err := g.Logout(ctx, vm, client); err != nil || len(anthropic.asked) == 0 {
		t.Errorf("%v, %v", err, anthropic.asked)
	}
	if _, err := v.Get(claudeSecret); !errors.Is(err, vault.ErrNone) {
		t.Errorf("the login is kept: %v", err)
	}
	if err := errors.Join(g.Delete(ctx, vm), g.Logout(ctx, vm, client)); err != nil {
		t.Error("without a vault:", err)
	}
	if err := g.Make(vm, "test"); err != nil { // for the cleanup
		t.Fatal(err)
	}

	// Its key is gone, and its login is not: it can still work.
	if v, err = vault.Open(g.Dir, vm); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(claudeSecret, []byte(`{"access":"a","refresh":"r","client":"c"}`)); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(g.Dir, vm+"."+claudeSecret)
	kept, err := os.ReadFile(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Delete(g.Dir, vm); err != nil { // the key goes with the rest
		t.Fatal(err)
	}
	if err := os.WriteFile(sealed, kept, 0o600); err != nil {
		t.Fatal(err)
	}
	anthropic.asked = nil
	if err := g.Logout(ctx, vm, client); err == nil || !strings.Contains(err.Error(), "claude.ai") || len(anthropic.asked) != 0 {
		t.Errorf("a login that cannot be read: %v", err)
	}
	if err := errors.Join(vault.Delete(g.Dir, vm), g.Make(vm, "test")); err != nil { // for the cleanup
		t.Fatal(err)
	}
}

func TestRules(t *testing.T) {
	c := func(f func(*config.Sandbox)) *config.Sandbox {
		s := &config.Sandbox{Agents: config.Agents{ClaudeCode: &config.ClaudeCode{}}}
		f(s)
		return s
	}
	write := func(host string) func(*config.Sandbox) {
		return func(s *config.Sandbox) { s.Network.Write = []config.Write{{Host: host, Any: true}} }
	}
	if err := Check(c(write("gitlab.com"))); err != nil {
		t.Error(err)
	}
	for _, bad := range []*config.Sandbox{c(write("api.anthropic.com")), c(write("192.0.2.1")), c(func(s *config.Sandbox) { s.Identities.GitHub = &config.GitHub{} })} {
		if Check(bad) == nil {
			t.Errorf("not refused: %+v", bad)
		}
	}
}

func TestPublic(t *testing.T) {
	serve := func(status int, body string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status); _, _ = io.WriteString(w, body) }))
		t.Cleanup(s.Close)
		return s.URL
	}
	a, b := netip.AddrFrom4([4]byte{192, 0, 2, 7}), netip.AddrFrom4([4]byte{192, 0, 2, 8})
	bad := []string{serve(200, "<html>"), serve(500, a.String()), serve(200, "2001:db8::1"), serve(200, ""), "http://127.0.0.1:1"}
	found, err := public(t.Context(), append(bad, serve(200, a.String()+"\n"), serve(200, b.String())))
	if err != nil || fmt.Sprint(found) != fmt.Sprint([]netip.Addr{a, b}) {
		t.Errorf("%v, %v", found, err)
	}
	if found, err := public(t.Context(), bad); err == nil {
		t.Errorf("%v", found)
	}
}

func TestSide(t *testing.T) {
	var answer []netip.Addr
	var fails error
	s := &side{find: func(context.Context) ([]netip.Addr, error) { return answer, fails }}
	if s.look(t.Context()) == nil {
		t.Error("no address passes")
	}
	first, second, other := netip.AddrFrom4([4]byte{8, 8, 8, 8}), netip.AddrFrom4([4]byte{8, 8, 4, 4}), netip.AddrFrom4([4]byte{1, 1, 1, 1})
	for _, a := range []netip.Addr{first, second, second} {
		answer = []netip.Addr{a}
		if err := s.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	fails = errors.New("no network")
	if s.look(t.Context()) == nil {
		t.Error("a failure passes")
	}
	now := s.now()
	if now.Refused(first) == nil || now.Refused(second) == nil || now.Refused(other) != nil || len(s.public) != 2 {
		t.Errorf("%v", s.public)
	}
	s.cards, s.read = []netip.Addr{other}, time.Now()
	if s.now().Refused(other) == nil {
		t.Error("the address of a network card is not refused")
	}
	s.read = time.Time{}
	_ = s.now()
	addrs, err := net.InterfaceAddrs()
	if err != nil || len(s.cards) != len(addrs) {
		t.Errorf("%d addresses of %d cards' (%v)", len(s.cards), len(addrs), err)
	}
}

// A log that cannot be put aside still gets every line, and does not wait at each one.
func TestJournalHeld(t *testing.T) {
	for what, hold := range map[string]func(path string) (free func() error, err error){
		"by a reader": func(path string) (func() error, error) { // Windows then refuses to rename it
			f, err := os.Open(path)
			return f.Close, err
		},
		"by what is in its place": func(path string) (func() error, error) { // on every system
			return func() error { return os.RemoveAll(path + ".1") }, os.MkdirAll(filepath.Join(path+".1", "x"), 0o700)
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "a.log")
			j, err := openLog(path)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close() //nolint:errcheck // a test's
			j.most = 1600
			line := func(i int) string { return fmt.Sprintf("line %03d\n", i) }
			write := func(from, to int) {
				t.Helper()
				for i := from; i < to; i++ {
					if n, err := io.WriteString(j, line(i)); err != nil || n != len(line(i)) {
						t.Fatalf("line %d: %d, %v", i, n, err)
					}
				}
			}
			write(0, 177) // the next one is over the limit
			free, err := hold(path)
			if err != nil {
				t.Fatal(err)
			}
			begun := time.Now()
			write(177, 187) // within the margin: one try, of about a second
			if took := time.Since(begun); took > 5*time.Second {
				t.Errorf("ten lines took %s", took)
			}
			old, _ := os.ReadFile(path + ".1") // a system that lets it be renamed has put it aside
			now, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 187 {
				if !strings.Contains(string(old)+string(now), line(i)) {
					t.Fatalf("line %d is lost", i)
				}
			}
			if err := free(); err != nil {
				t.Fatal(err)
			}
			write(187, 400)
			if info, err := os.Stat(path + ".1"); err != nil || info.IsDir() || j.size > j.most || j.late != 0 {
				t.Errorf("never put aside again: %v, %d bytes", err, j.size)
			}
		})
	}
}

func TestJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	for range 2 { // a second process goes on in the same file
		j, err := openLog(path)
		if err != nil {
			t.Fatal(err)
		}
		j.most = 100
		for i := range 9 {
			if _, err := fmt.Fprintf(j, "line %d of ten letters\n", i); err != nil {
				t.Fatal(err)
			}
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := os.ReadDir(filepath.Dir(path))
	last, err := os.ReadFile(path)
	if err != nil || len(files) != 2 || len(last) > 100 || !strings.HasSuffix(string(last), "line 8 of ten letters\n") {
		t.Errorf("%d files, %q, %v", len(files), last, err)
	}
}
