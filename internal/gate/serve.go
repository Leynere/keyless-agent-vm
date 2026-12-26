// Package gate runs the proxy of each sandbox in a process of its own, which stays when the command that started it ends.
// The other commands speak to it through a socket in a folder that only the CLI's account opens: a sandbox reaches one port
// of my machine, the proxy's, so what it could ask there must never include lifting its own stop.
package gate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
	"github.com/Leynere/keyless-agent-vm/internal/config"
	"github.com/Leynere/keyless-agent-vm/internal/disk"
	"github.com/Leynere/keyless-agent-vm/internal/proxy"
	"github.com/Leynere/keyless-agent-vm/internal/values"
	"github.com/Leynere/keyless-agent-vm/internal/vault"
)

const (
	maxBody = 32 << 20 // the size of the largest question that Anthropic takes
	maxLog  = 64 << 20 // of each of the two files kept
)

// secrets are what the vault holds for the proxy itself.
const (
	proxySecret  = "proxy"
	configSecret = "config" // no secret, but what the proxy obeys
	claudeSecret = "claude"
)

type own struct {
	Port     int    `json:"port"`
	Password string `json:"password"`
	Cert     []byte `json:"cert"`
	Key      []byte `json:"key"`
}

func load(v *vault.Vault) (*own, error) {
	b, err := v.Get(proxySecret)
	if err != nil {
		return nil, err
	}
	o := &own{}
	if json.Unmarshal(b, o) != nil || o.Port <= 0 { // the cause could quote it
		return nil, errors.New("what the vault holds for the proxy cannot be read")
	}
	return o, nil
}

// orders are the parts of a sandbox's config that its proxy obeys. They are kept with its secrets, as they were when the CLI
// last accepted them: destroy needs the proxy, and the file can have changed since, or be gone.
type orders struct {
	Agents     config.Agents     `json:"agents"`
	Network    config.Network    `json:"network"`
	Identities config.Identities `json:"identities"`
}

func ordersOf(c *config.Sandbox) orders { return orders{c.Agents, c.Network, c.Identities} }

// rules are those of the config's hosts. An entry of network.write cannot loosen those of an identity or an agent.
func rules(c orders, claude *claudecode.Login) (map[string]*proxy.Rule, error) {
	all := map[string]*proxy.Rule{}
	if c.Identities.GitHub != nil {
		return nil, errors.New("identities.github: not supported yet") // its token comes with F3 (docs/plan.md)
	}
	if claude != nil {
		all = claude.Rules()
	}
	for i, w := range c.Network.Write {
		if all[w.Host] != nil {
			return nil, fmt.Errorf("network.write.%d: %s has rules of its own, those of an identity or of an agent", i, w.Host)
		}
		if a, err := netip.ParseAddr(w.Host); err == nil {
			return nil, fmt.Errorf("network.write.%d: %s is an address", i, a)
		}
		all[w.Host] = proxy.WriteHost(w.Host, w.Any)
	}
	return all, nil
}

// Check refuses a config whose hosts contradict each other, before anything is made.
func Check(c *config.Sandbox) error {
	var claude *claudecode.Login
	if c.Agents.ClaudeCode != nil {
		claude = &claudecode.Login{}
	}
	_, err := rules(ordersOf(c), claude)
	return err
}

// Server is what the process of a proxy is given.
type Server struct {
	Dir    string // of the vaults, the sockets and the logs
	VM     string
	Values *values.List
	// Public finds my public addresses. The first time, there must be one.
	Public func(context.Context) ([]netip.Addr, error)

	tick, age time.Duration // of side, for the tests
	bound     func()        // called once a stop finds this process, for the tests
}

// Serve is the process of a proxy, until ctx ends or stop is asked for. It calls ready once it answers, and ends when that
// fails: the command that started it is gone, and nobody knows of it.
func (s *Server) Serve(ctx context.Context, ready func() error) error {
	signal.Ignore(syscall.SIGPIPE) // or a ready that fails would kill it on the spot
	log.SetOutput(io.Discard)      // Go's HTTP client writes there what a server sent: the file of the crashes is for crashes only
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	v, err := vault.Open(s.Dir, s.VM)
	if err != nil {
		return err
	}
	held, err := load(v)
	if err != nil {
		return err
	}
	authority, err := proxy.LoadAuthority(held.Cert, held.Key)
	if err != nil {
		return err
	}
	b, err := v.Get(configSecret)
	if err != nil {
		return err
	}
	var c orders
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	var claude *claudecode.Login
	if c.Agents.ClaudeCode != nil {
		if claude, err = claudecode.New(vault.Store{Vault: v, Secret: claudeSecret}, &http.Client{}); err != nil {
			return err
		}
	}
	all, err := rules(c, claude)
	if err != nil {
		return err
	}
	side := &side{find: s.Public, tick: cmp.Or(s.tick, 10*time.Second), age: cmp.Or(s.age, 5*time.Minute)}
	// The port says that no other process serves this sandbox: the socket and the log are then ours.
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(held.Port)))
	if err != nil {
		return fmt.Errorf("the sandbox's port is taken, by another program if its proxy is stopped. It cannot change: if this lasts, destroy the sandbox and create it again: %w", err)
	}
	defer l.Close() //nolint:errcheck // the proxy closes it too
	out, err := openLog(filepath.Join(s.Dir, s.VM+logSuffix))
	if err != nil {
		return err
	}
	defer out.Close() //nolint:errcheck // each line is written at once
	log := slog.New(slog.NewJSONHandler(out, nil))
	kept, err := openState(s.Dir, s.VM)
	if err != nil {
		return err
	}
	defer kept.f.Close() //nolint:errcheck // each change is synced
	conf := settings(c, s.Values, side, all, kept, log)
	conf.Password, conf.Authority = held.Password, authority
	p, err := proxy.New(conf)
	if err != nil {
		return err
	}
	asks, err := listen(socket(s.Dir, s.VM))
	if err != nil {
		return err
	}
	var agent signer // not a nil *Login, which would not be a nil signer
	if claude != nil {
		agent = claude
	}
	h := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: control(ctx, p, agent, kept, stop, signInTime)}
	ended := make(chan error, 2)
	go func() { ended <- h.Serve(asks) }()
	// From here on, a stop finds this process. One that came before may have been for a destroy, and the vault be gone.
	err = func() error {
		if s.bound != nil {
			s.bound()
		}
		if _, err := vault.Open(s.Dir, s.VM); err != nil {
			return err
		}
		if err := side.look(ctx); err != nil {
			return err
		}
		go func() { ended <- p.Serve(l) }()
		go side.follow(ctx, log)
		log.Info("started")
		if err := ready(); err != nil {
			return fmt.Errorf("the command that started this proxy is gone: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-ended:
			return err
		}
	}()
	if ctx.Err() != nil {
		err = nil
	}
	if err != nil { // whoever started it has stopped listening
		log.Error("ended", "why", err.Error())
	} else {
		log.Info("ended")
	}
	return errors.Join(err, finish(ctx, p, agent, h))
}

// finish ends the proxy, then its login, then the control socket, whose absence tells a stop that nothing runs anymore.
func finish(ctx context.Context, p io.Closer, agent signer, h *http.Server) error {
	err := p.Close()
	if agent != nil {
		agent.Finish()
	}
	// The answer to the command that asked for the stop goes first.
	last, end := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer end()
	return errors.Join(err, h.Shutdown(last))
}

// settings gives what the config and the state say of a proxy.
func settings(c orders, list *values.List, side *side, all map[string]*proxy.Rule, kept *state, log *slog.Logger) proxy.Config {
	return proxy.Config{
		Side: side.now, Resolver: net.DefaultResolver, Rules: all, Values: list,
		Unreadable: c.Network.Unreadable == "allow", Open: c.Network.Mode == "open", MaxBody: maxBody, Log: log,
		Stopped: !kept.read().Open,
		OnStop: func(f *values.Found) {
			if err := kept.write(note{Line: f.Line, Where: f.Where}); err != nil {
				log.Error("the stop is not whole on the disk", "why", err.Error())
			}
			log.Warn("stopped by a forbidden value", "line_of_the_list", f.Line, "where", f.Where)
		},
	}
}

const (
	logSuffix    = ".log"
	crashSuffix  = ".crash" // what Go writes when the process dies of a bug
	stateSuffix  = ".state"
	socketSuffix = ".sock"
)

// state is the file that says whether a proxy is open, or what closed it. Anything else than a clear yes means closed, and
// closing only needs the file to be cut: a full disk cannot keep it open. It is a file of its own since a sandbox can fill the
// log, and so push out of it why it was stopped.
type state struct {
	mu sync.Mutex
	f  *os.File
}

type note struct {
	Open  bool   `json:"open"`
	Line  int    `json:"line"` // of the forbidden values
	Where string `json:"where"`
}

func openState(dir, vm string) (*state, error) {
	f, err := os.OpenFile(filepath.Join(dir, vm+stateSuffix), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // the vault has checked the name
	return &state{f: f}, err
}

// newState is the one of a new sandbox.
func newState(dir, vm string) error {
	s, err := openState(dir, vm)
	if err != nil {
		return err
	}
	return errors.Join(s.write(note{Open: true}), s.f.Close(), disk.SyncAbove(s.f.Name()))
}

func (s *state) read() (n note) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := make([]byte, 4096)
	size, err := s.f.ReadAt(b, 0)
	if !errors.Is(err, io.EOF) || json.Unmarshal(b[:size], &n) != nil {
		return note{}
	}
	return n
}

func (s *state) write(n note) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := errors.Join(s.f.Truncate(0), s.f.Sync()); err != nil {
		return err
	}
	_, err = s.f.WriteAt(b, 0)
	return errors.Join(err, s.f.Sync())
}

// maxSocket is the length that the path of a socket must not reach: macOS has the lowest limit.
const maxSocket = 104

// socket names it by the id that ends the VM's name, to keep its path short.
func socket(dir, vm string) string {
	return filepath.Join(dir, vm[strings.LastIndex(vm, "-")+1:]+socketSuffix)
}

func listen(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) { // of a process that was killed
		return nil, err
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, fmt.Errorf("the socket %s is not opened, maybe because its path is long: %w", path, err)
	}
	return l, os.Chmod(path, 0o600)
}

// status is what the process says of itself.
type status struct {
	Stopped  bool   `json:"stopped"` // by a forbidden value
	Line     int    `json:"line"`
	Where    string `json:"where"`
	Ending   bool   `json:"ending"` // it lets nothing through anymore, and its socket is soon gone
	Tested   bool   `json:"tested"`
	SignedIn bool   `json:"signedIn"`
}

// signer is an agent's login.
type signer interface {
	OpenSignIn(claudecode.Code)
	CloseSignIn()
	SignedIn() bool
	Finish()
}

// signInTime is how long a sign-in stays open at most.
const signInTime = 15 * time.Minute

// control answers the CLI's commands. The agent is nil when the config has none.
func control(ctx context.Context, p *proxy.Proxy, agent signer, kept *state, stop func(), signInTime time.Duration) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		s := status{Stopped: p.Stopped(), Ending: ctx.Err() != nil || p.Closed(), Tested: p.Tested(), SignedIn: agent != nil && agent.SignedIn()}
		if s.Stopped {
			n := kept.read()
			s.Line, s.Where = n.Line, n.Where
		}
		_ = json.MarshalWrite(w, s)
	})
	m.HandleFunc("POST /expect", func(_ http.ResponseWriter, r *http.Request) { p.ExpectTest(r.FormValue("value")) })
	m.HandleFunc("POST /resume", func(w http.ResponseWriter, _ *http.Request) {
		if !p.Stopped() {
			return
		}
		if err := kept.write(note{Open: true}); err != nil { // it would be stopped again at the next start
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		p.Resume()
	})
	one := make(chan struct{}, 1)
	m.HandleFunc("POST /sign-in", func(w http.ResponseWriter, r *http.Request) { // it lasts as long as this request
		if agent == nil {
			http.Error(w, "this sandbox has no agent that signs in", http.StatusNotFound)
			return
		}
		var code claudecode.Code
		if b, err := io.ReadAll(io.LimitReader(r.Body, 8192)); err != nil || json.Unmarshal(b, &code) != nil || code.Given == "" || code.Real == "" {
			http.Error(w, "the code of this sign-in cannot be read", http.StatusBadRequest)
			return
		}
		select {
		case one <- struct{}{}:
			defer func() { <-one }()
		case <-r.Context().Done():
			return
		}
		agent.OpenSignIn(code)
		defer agent.CloseSignIn()
		if http.NewResponseController(w).Flush() != nil {
			return
		}
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		case <-time.After(signInTime):
		}
	})
	m.HandleFunc("POST /stop", func(http.ResponseWriter, *http.Request) { stop() })
	return m
}

// side follows the addresses of my side while the proxy runs.
type side struct {
	find func(context.Context) ([]netip.Addr, error)
	tick time.Duration // between two looks at the network cards
	age  time.Duration // of a public address that is looked up again

	mu     sync.Mutex
	public []netip.Addr // the last ones found, the current one at the end
	cards  []netip.Addr
	read   time.Time
}

func (s *side) look(ctx context.Context) error {
	found, err := s.find(ctx)
	if err == nil && len(found) == 0 {
		err = errors.New("no address")
	}
	if err != nil {
		return fmt.Errorf("my public address is not known, so it cannot be refused to the sandbox: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range found {
		s.public = append(slices.DeleteFunc(s.public, func(b netip.Addr) bool { return a == b }), a)
	}
	s.public = s.public[max(0, len(s.public)-16):]
	return nil
}

// now is asked at each connection, so it reads the network cards again after a while only.
func (s *side) now() proxy.Side {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.read) > 5*time.Second {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			s.cards, s.read = nil, time.Now()
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					s.cards = append(s.cards, p.Addr())
				}
			}
		}
	}
	return proxy.NewSide(slices.Concat(s.public, s.cards)...)
}

// follow looks my public address up again once it has its age, since a provider can change it at any time, and at once when
// my machine moves to another network.
func (s *side) follow(ctx context.Context, log *slog.Logger) {
	t := time.NewTicker(s.tick)
	defer t.Stop()
	last, network := time.Now(), cards()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if now := cards(); time.Since(last) < s.age && now == network {
			continue
		}
		last, network = time.Now(), cards()
		if err := s.look(ctx); err != nil && ctx.Err() == nil {
			log.Warn("the public address known before is kept", "why", err.Error())
			last = last.Add(-s.age * 4 / 5) // sooner than the next time
		}
	}
}

func cards() string {
	all, _ := net.InterfaceAddrs()
	return fmt.Sprint(all)
}

// services answer with the address that a request comes from.
var services = []string{"https://checkip.amazonaws.com", "https://api.ipify.org"}

// Public asks two services for my public IPv4 address, and gives all their answers: one that lies can only have the sandbox
// refused one more address. My IPv6 ones are on my network cards.
func Public(ctx context.Context) ([]netip.Addr, error) { return public(ctx, services) }

func public(ctx context.Context, services []string) ([]netip.Addr, error) {
	ctx, end := context.WithTimeout(ctx, 10*time.Second)
	defer end()
	dialer := &net.Dialer{}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", addr)
	}}}
	found, errs := make([]netip.Addr, len(services)), make([]error, len(services))
	var w sync.WaitGroup
	for i, service := range services {
		w.Go(func() { found[i], errs[i] = ask(ctx, client, service) })
	}
	w.Wait()
	found = slices.DeleteFunc(found, func(a netip.Addr) bool { return !a.IsValid() })
	if len(found) == 0 {
		return nil, errors.Join(errs...)
	}
	return found, nil
}

func ask(ctx context.Context, client *http.Client, service string) (netip.Addr, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, service, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	a, err := client.Do(r)
	if err != nil {
		return netip.Addr{}, err
	}
	defer a.Body.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(a.Body, 64))
	if err != nil {
		return netip.Addr{}, err
	}
	addr, err := netip.ParseAddr(string(bytes.TrimSpace(b)))
	if err != nil || a.StatusCode != http.StatusOK || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("%s does not answer with an IPv4 address", service)
	}
	return addr, nil
}

// journal is the log of a proxy, in two files at most: a sandbox makes as many requests as it wants.
type journal struct {
	path string
	most int64

	mu   sync.Mutex
	f    *os.File
	size int64
	late int64 // the size to reach before another try, once the file could not be put aside
}

func openLog(path string) (*journal, error) {
	j := &journal{path: path, most: maxLog}
	return j, j.open()
}

func (j *journal) open() error {
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	j.f, j.size = f, info.Size()
	return nil
}

func (j *journal) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.size+int64(len(b)) > max(j.most, j.late) {
		aside := errors.Join(j.f.Close(), disk.Replace(j.path, j.path+".1"))
		if err := j.open(); err != nil {
			return 0, err
		}
		j.late = 0
		if aside != nil { // on Windows, another program reads it: a log over its size is better than one that says nothing
			j.late = j.size + max(j.most/16, int64(len(b))) // each try can wait for a second, and the requests with it
		}
	}
	n, err := j.f.Write(b)
	j.size += int64(n)
	return n, err
}

func (j *journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.f.Close()
}
