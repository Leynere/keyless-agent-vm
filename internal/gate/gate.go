package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/proxy"
	"github.com/Leynere/keyless-agent-vm/internal/vault"
)

// Gate gives each sandbox its proxy.
type Gate struct {
	Dir string // of the vaults, the sockets and the logs, which only the CLI's account opens
	// Command is the program that calls Serve for a VM, and writes Ready once it answers, or why it does not.
	Command func(vm string) *exec.Cmd

	between func() // called by Delete after its first stop, for the tests
}

// Ready is what the process of a proxy writes once it answers.
const Ready = "ready"

// patience is how long a proxy may take to answer: it looks up my public address first.
const patience = 30 * time.Second

// stopping is how long a proxy may take to stop: a renewal of the agent's login on its way goes to its end first.
const stopping = claudecode.AnswerTime + 15*time.Second

// Make makes what the proxy of a VM holds for itself: its port, which stays the same since the runtime opens that one only,
// its password, and its certificate authority.
func (g *Gate) Make(vm, name string) error {
	if path := socket(g.Dir, vm); len(path) >= maxSocket { // now, or nothing could be asked of the proxy, not even to stop
		return fmt.Errorf("the path of the socket %s is too long for the system: it must be shorter than %d characters", path, maxSocket)
	}
	v, err := vault.New(g.Dir, vm)
	if err != nil {
		return err
	}
	o := own{Password: rand.Text() + rand.Text()}
	if o.Cert, o.Key, err = proxy.NewAuthority(name); err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // it does not wait
	if err != nil {
		return err
	}
	o.Port = l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		return err
	}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := v.Put(proxySecret, b); err != nil {
		return err
	}
	return newState(g.Dir, vm)
}

// Way is what the VM needs to use its proxy.
type Way struct {
	Port     int
	Password string
	Cert     []byte // of the authority that the VM trusts
}

// Way gives the way of a VM.
func (g *Gate) Way(vm string) (Way, error) {
	v, err := vault.Open(g.Dir, vm)
	if err != nil {
		return Way{}, err
	}
	o, err := load(v)
	if err != nil {
		return Way{}, err
	}
	return Way{o.Port, o.Password, o.Cert}, nil
}

// Start starts the proxy of a VM, again if it runs, with a config that was checked, or with the last one when it is nil.
func (g *Gate) Start(ctx context.Context, vm string, c *config.Sandbox) error {
	if err := g.Stop(ctx, vm); err != nil {
		return err
	}
	v, err := vault.Open(g.Dir, vm)
	if err != nil { // before anything is made for a sandbox that is gone
		return err
	}
	if c != nil {
		b, err := json.Marshal(ordersOf(c))
		if err != nil {
			return err
		}
		if err := v.Put(configSecret, b); err != nil {
			return err
		}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close() //nolint:errcheck // only read
	crash, err := openCrash(filepath.Join(g.Dir, vm+crashSuffix))
	if err != nil {
		return errors.Join(err, w.Close())
	}
	p := g.Command(vm)
	p.Stdout, p.Stderr, p.SysProcAttr = w, crash, detached()
	err = p.Start()
	_, _ = w.Close(), crash.Close() // the process has its own
	if err != nil {
		return err
	}
	said := make(chan string, 1)
	go func() { // it ends when the process closes its side, or dies
		b, _ := io.ReadAll(io.LimitReader(r, 4096))
		said <- strings.TrimSpace(string(b))
	}()
	ctx, end := context.WithTimeout(ctx, patience)
	defer end()
	select {
	case text := <-said:
		if text == Ready {
			return p.Process.Release()
		}
		err = fmt.Errorf("the proxy did not start: %s", text)
	case <-ctx.Done():
		err = fmt.Errorf("the proxy did not start: %w", ctx.Err())
	}
	_ = p.Process.Kill() // it ended by itself, or must
	_ = p.Wait()
	return err
}

const maxCrash = 1 << 20 // bytes that a new start still adds to

// openCrash opens the file of a proxy's crashes, which keeps those before: they are looked for once it was started again.
func openCrash(path string) (*os.File, error) {
	if info, err := os.Stat(path); err == nil && info.Size() > maxCrash {
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // the vault has checked the name
}

// Stop stops the proxy of a VM, and returns once it answers no more. One that does not run is no error.
func (g *Gate) Stop(ctx context.Context, vm string) error {
	ctx, end := context.WithTimeout(ctx, stopping)
	defer end()
	for {
		err := g.tell(ctx, vm, "/stop")
		if errors.Is(err, errAbsent) {
			return nil
		}
		select { // one that is ending can cut the connection: only its absence says that it has
		case <-ctx.Done():
			return fmt.Errorf("the proxy does not stop: %w", errors.Join(ctx.Err(), err))
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Delete stops the proxy of a VM and deletes all that is kept for it, its log included. While the proxy may run, it deletes
// nothing: without its socket, nobody could stop it anymore.
func (g *Gate) Delete(ctx context.Context, vm string) error {
	if err := g.Stop(ctx, vm); err != nil {
		return err
	}
	if g.between != nil {
		g.between()
	}
	// Then the process of a start that was killed can still come: it is stopped here, or finds no vault and ends.
	if err := errors.Join(vault.Delete(g.Dir, vm), g.Stop(ctx, vm)); err != nil {
		return err
	}
	err := vault.Delete(g.Dir, vm)
	if left := os.Remove(socket(g.Dir, vm)); left != nil && !errors.Is(left, fs.ErrNotExist) { // of a proxy that was killed
		err = errors.Join(err, left)
	}
	return err
}

// Logout has the agent's login revoked, and forgets it once it is refused. The VM is stopped by then. One that was never
// signed in, or whose vault is gone, is no error. One that the vault still holds with its key gone is: it can still work.
func (g *Gate) Logout(ctx context.Context, vm string, client *http.Client) error {
	if err := g.Stop(ctx, vm); err != nil {
		return err
	}
	v, err := vault.Open(g.Dir, vm)
	if errors.Is(err, vault.ErrNone) {
		left, err := vault.Holds(g.Dir, vm, claudeSecret)
		if err == nil && left {
			err = errors.New("the key of this sandbox's Claude login is gone from the keychain, so it cannot be logged out from here: revoke it on claude.ai, then destroy with --force")
		}
		return err
	}
	if err != nil {
		return err
	}
	l, err := claudecode.New(vault.Store{Vault: v, Secret: claudeSecret}, client)
	if err != nil {
		return err
	}
	return l.Logout(ctx)
}

// Logs gives the files of a proxy's log, the older first, then the one of its crashes if it had any.
func (g *Gate) Logs(vm string) []string {
	var all []string
	for _, end := range []string{logSuffix + ".1", logSuffix} {
		path := filepath.Join(g.Dir, vm+end)
		if _, err := os.Lstat(path); err == nil {
			all = append(all, path)
		}
	}
	crash := filepath.Join(g.Dir, vm+crashSuffix)
	if info, err := os.Lstat(crash); err == nil && info.Size() > 0 {
		all = append(all, crash)
	}
	return all
}

// Test has the VM send a value of mine to a name that only the proxy answers, and checks that it came through this proxy.
func (g *Gate) Test(ctx context.Context, vm string, send func(url, header string) error) error {
	value := rand.Text()
	if err := g.tell(ctx, vm, "/expect?value="+value); err != nil {
		return err
	}
	err := send("https://"+proxy.TestHost+"/", "X-Self-Test: "+value)
	s, unknown := g.status(ctx, vm)
	switch {
	case unknown != nil:
		return errors.Join(err, unknown)
	case s.Stopped:
		return s.why()
	case s.Ending:
		return errEnding
	case err != nil || !s.Tested:
		return errors.Join(errors.New("the VM's traffic does not come through its proxy"), err)
	}
	return nil
}

// ErrStopped says that a forbidden value closed the proxy.
var ErrStopped = errors.New("the sandbox sent a forbidden value, so its network is closed: see its log, then resume")

// Up says why the proxy of a VM lets nothing through, if it does not.
func (g *Gate) Up(ctx context.Context, vm string) error {
	s, err := g.status(ctx, vm)
	switch {
	case err != nil:
		return err
	case s.Stopped:
		return s.why()
	case s.Ending:
		return errEnding
	}
	return nil
}

func (s status) why() error {
	if s.Line == 0 { // the proxy could not write it down
		return ErrStopped
	}
	return fmt.Errorf("%w (line %d of the list of forbidden values, in %q)", ErrStopped, s.Line, s.Where)
}

// Resume lets the traffic through again, after a forbidden value stopped it.
func (g *Gate) Resume(ctx context.Context, vm string) error { return g.tell(ctx, vm, "/resume") }

// SignIn opens the proxy to one sign-in of the agent, with this code, while during runs: the proxy closes it when this request
// ends, also because this program was killed.
func (g *Gate) SignIn(ctx context.Context, vm string, code claudecode.Code, during func() error) error {
	b, err := json.Marshal(code)
	if err != nil {
		return errors.New("the code of the sign-in cannot be sent to the proxy") // the cause could quote it
	}
	ctx, end := context.WithCancel(ctx)
	defer end()
	late := time.AfterFunc(10*time.Second, end)
	a, err := g.call(ctx, vm, http.MethodPost, "/sign-in", bytes.NewReader(b))
	late.Stop()
	if err != nil {
		return err
	}
	defer a.Body.Close() //nolint:errcheck // only read
	return during()
}

// SignedIn says whether the proxy holds the agent's login.
func (g *Gate) SignedIn(ctx context.Context, vm string) (bool, error) {
	s, err := g.status(ctx, vm)
	return s.SignedIn, err
}

func (g *Gate) status(ctx context.Context, vm string) (s status, err error) {
	err = g.ask(ctx, vm, http.MethodGet, "/status", &s)
	return s, err
}

func (g *Gate) tell(ctx context.Context, vm, path string) error {
	return g.ask(ctx, vm, http.MethodPost, path, nil)
}

// errEnding says that the process is about to end, which can last as long as a renewal of the agent's login.
var errEnding = errors.New("the proxy of this sandbox is stopping: start the sandbox once it has")

// errAbsent says that the process does not run.
var errAbsent = errors.New("the proxy of this sandbox does not run: start the sandbox")

func (g *Gate) ask(ctx context.Context, vm, method, path string, into any) error {
	ctx, end := context.WithTimeout(ctx, 10*time.Second)
	defer end()
	a, err := g.call(ctx, vm, method, path, nil)
	if err != nil {
		return err
	}
	defer a.Body.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(a.Body, 4096))
	if err != nil || into == nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// call gives an answer that is no error. Its body is to close.
func (g *Gate) call(ctx context.Context, vm, method, path string, body io.Reader) (*http.Response, error) {
	var dialer net.Dialer
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, "unix", socket(g.Dir, vm))
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, refused) { // any other failure says nothing of the process
			return nil, errAbsent
		}
		if err != nil { // for a missing folder, Windows says that the network is dead
			if _, none := os.Lstat(g.Dir); errors.Is(none, fs.ErrNotExist) {
				return nil, errAbsent
			}
		}
		return c, err
	}}}
	r, err := http.NewRequestWithContext(ctx, method, "http://proxy"+path, body)
	if err != nil {
		return nil, err
	}
	a, err := client.Do(r)
	if err != nil {
		return nil, err
	}
	if a.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(a.Body, 4096))
		_ = a.Body.Close()
		return nil, fmt.Errorf("the proxy: %s", strings.TrimSpace(string(b)))
	}
	return a, nil
}
