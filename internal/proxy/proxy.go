package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/values"
)

// TestHost is a name that no server has: the proxy answers it itself, so the CLI's self-test can see that the sandbox's
// traffic comes through here.
const TestHost = "self-test.keyless-agent-vm.invalid"

const (
	maxConns = 500             // open at one time
	bodyTime = 5 * time.Minute // to receive a body that is held
	halfTime = 5 * time.Minute // for the end of a tunnel once one side is done
)

// Config is what one sandbox's proxy needs.
type Config struct {
	Password  string // what the sandbox gives to use the proxy, so that no other program of my machine does
	Authority *Authority
	Side      func() Side // my side's addresses, which can change while the proxy runs
	Resolver  Resolver
	Rules     map[string]*Rule // by host name, in lower case; the other hosts are only read
	Values    *values.List
	// Unreadable lets through the uploads that cannot be checked against the forbidden values (network.unreadable: allow).
	Unreadable bool
	// Open lets the hosts without a rule through, whole and unread, on any port (network.mode: open).
	Open    bool
	MaxBody int64 // bytes of a write, held whole while it is checked
	Log     *slog.Logger
	// Stopped starts the proxy closed, and OnStop is called when it closes: a forbidden value stops the sandbox until Resume,
	// also across a restart of the proxy.
	Stopped bool
	OnStop  func(*values.Found)
}

// Proxy is the only way out of one sandbox.
type Proxy struct {
	Config
	password [sha256.Size]byte
	forward  *httputil.ReverseProxy
	outer    *http.Server // what the sandbox speaks to
	inner    *http.Server // what is in the tunnels it opens, decrypted
	tunnels  *tunnels
	connect  func(context.Context, netip.AddrPort) (net.Conn, error)

	held   *budget       // by the bodies being checked or sent
	checks chan struct{} // the heads and bodies checked at one time: a crafted one takes a processor for a while

	mu      sync.Mutex
	stopped bool
	closed  bool
	running context.Context // of every request and tunnel, ended by a stop
	cut     context.CancelFunc
	test    string // the value the self-test must send
	seen    bool
}

// New makes a proxy. Serve starts it.
func New(c Config) (*Proxy, error) {
	if len(c.Password) < 32 || c.Authority == nil || c.Side == nil || c.Resolver == nil || c.Values == nil || c.MaxBody <= 0 || c.Log == nil {
		return nil, errors.New("the proxy misses a part of its config")
	}
	p := &Proxy{
		Config: c, password: sha256.Sum256([]byte(c.Password)), stopped: c.Stopped,
		tunnels: &tunnels{ready: make(chan net.Conn), closed: make(chan struct{})},
		held:    &budget{left: 4 * c.MaxBody, freed: make(chan struct{})}, checks: make(chan struct{}, max(1, runtime.NumCPU()/4)),
	}
	p.running, p.cut = context.WithCancel(context.Background())
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	p.connect = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", to.String())
	}
	p.forward = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL.RawQuery = r.In.URL.RawQuery }, // sent as it was checked
		Transport: &http.Transport{
			// No Proxy: the settings of my machine do not count here.
			DialContext: p.dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, DisableCompression: true,
			TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConns: 100, MaxIdleConnsPerHost: 10,
		},
		FlushInterval: -1, // each piece of an answer is passed on as it comes
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Alt-Svc") // another way to the server, not through here
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			w.(*counter).cause = err
			refuse(w, http.StatusBadGateway, forSandbox(err))
		},
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError), // its lines hold URLs
	}
	quiet := slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	p.outer = &http.Server{Handler: http.HandlerFunc(p.serveOuter), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute, MaxHeaderBytes: 32 << 10, ErrorLog: quiet}
	p.inner = &http.Server{
		Handler: http.HandlerFunc(p.serveInner), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute, MaxHeaderBytes: 32 << 10, ErrorLog: quiet,
		TLSConfig: &tls.Config{NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12},
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, tunnelKey{}, c.(*tls.Conn).NetConn().(*tunnel))
		},
	}
	return p, nil
}

// Serve answers the sandbox until Close.
func (p *Proxy) Serve(l net.Listener) error {
	go p.inner.Serve(p.tunnels) //nolint:errcheck // it ends with Close
	return p.outer.Serve(&limited{l, make(chan struct{}, maxConns)})
}

// Close ends everything at once.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.cut()
	p.stopped, p.closed = true, true
	p.mu.Unlock()
	return errors.Join(p.outer.Close(), p.inner.Close())
}

// Resume lifts the stop put by a forbidden value.
func (p *Proxy) Resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped && !p.closed {
		p.stopped = false
		p.running, p.cut = context.WithCancel(context.Background())
	}
}

func (p *Proxy) stop(f *values.Found) {
	p.mu.Lock()
	first := !p.stopped
	p.stopped = true
	p.cut()
	p.mu.Unlock()
	if first && p.OnStop != nil {
		p.OnStop(f)
	}
}

// ExpectTest says which value the self-test is about to send, and Tested whether it came.
func (p *Proxy) ExpectTest(value string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.test, p.seen = value, false
}

// Tested says whether the value of ExpectTest came through.
func (p *Proxy) Tested() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen
}

// begin gives the context of a request or a tunnel, or false while the sandbox is stopped.
func (p *Proxy) begin(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(ctx)
	unlink := context.AfterFunc(p.running, cancel)
	return ctx, func() { unlink(); cancel() }, true
}

var errStopped = errors.New("a forbidden value was found in a request of this sandbox: its traffic is stopped until its owner looks and resumes it")

// forSandbox gives what the sandbox may know of a failed connection. The rest of the error can name my machine's address or
// its DNS server.
func forSandbox(err error) error {
	var own refusal
	var cert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &own):
		return own
	case errors.As(err, &cert):
		return errors.New("the server's certificate is not valid")
	}
	return errors.New("the server was not found, cannot be reached or ended the connection")
}

func refuse(w http.ResponseWriter, status int, why error) {
	http.Error(w, "keyless-agent-vm: "+why.Error(), status)
}

// serveOuter takes what the sandbox sends to its proxy: plain HTTP requests, and the tunnels of everything else.
func (p *Proxy) serveOuter(w http.ResponseWriter, r *http.Request) {
	_, password, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
	if sum := sha256.Sum256([]byte(password)); subtle.ConstantTimeCompare(sum[:], p.password[:]) != 1 {
		p.Log.Info("refused", "why", "no password of the sandbox")
		w.Header().Set("Proxy-Authenticate", `Basic realm="keyless-agent-vm"`)
		refuse(w, http.StatusProxyAuthRequired, errors.New("this proxy is for its own sandbox"))
		return
	}
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		refuse(w, http.StatusBadRequest, errors.New("this is a proxy: it takes the full URL of a plain HTTP request, or CONNECT"))
		return
	}
	host, port, err := split(r.URL.Host, 80)
	if err != nil {
		p.Log.Info("refused", "why", err.Error())
		refuse(w, http.StatusBadRequest, err)
		return
	}
	p.serve(w, r, "http", host, port)
}

// split gives the one spelling of a host, and its port.
func split(hostport string, port uint16) (string, uint16, error) {
	host := hostport
	if h, digits, err := net.SplitHostPort(hostport); err == nil {
		n, err := strconv.ParseUint(digits, 10, 16)
		if err != nil || n == 0 {
			return "", 0, errors.New("the port is not a number from 1 to 65535")
		}
		host, port = h, uint16(n)
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); err == nil {
		return a.Unmap().String(), port, nil
	}
	name, err := hostName(host)
	return name, port, err
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := split(r.Host, 443)
	if err != nil {
		p.Log.Info("refused", "why", err.Error())
		refuse(w, http.StatusBadRequest, err)
		return
	}
	ctx, end, ok := p.begin(context.WithoutCancel(r.Context()))
	if !ok {
		p.Log.Info("refused", "why", "stopped")
		refuse(w, http.StatusForbidden, errStopped)
		return
	}
	var server net.Conn
	whole := p.Open && p.Rules[host] == nil && host != TestHost
	if whole {
		if server, err = p.dialHost(ctx, host, port); err != nil {
			end()
			p.Log.Info("failed", "host", p.shown(host), "port", port, "method", "CONNECT", "why", p.shown(err.Error()))
			refuse(w, http.StatusBadGateway, forSandbox(err))
			return
		}
	}
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		end()
		return
	}
	_, err = client.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	client = &hijacked{Conn: client, read: buffered.Reader}
	switch {
	case err != nil:
		shut(client)
		if server != nil {
			shut(server)
		}
		end()
	case whole:
		p.Log.Info("passed", "host", p.shown(host), "port", port, "method", "CONNECT", "status", http.StatusOK)
		pass(ctx, client, server)
		end()
	default:
		end() // a stop leaves this connection open: it refuses each request in it, and says why
		t := &tunnel{Conn: client, host: host, port: port}
		p.tunnels.add(tls.Server(t, &tls.Config{
			NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12,
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				// The name the client asks for is the one it opened the tunnel to. An address has none.
				if _, err := netip.ParseAddr(host); (err != nil || h.ServerName != "") && !strings.EqualFold(strings.TrimSuffix(h.ServerName, "."), host) {
					return nil, errors.New("the TLS server name is not the host of the tunnel")
				}
				return p.Authority.certificate(host)
			},
		}))
	}
}

// pass copies both ways until one side ends or the sandbox is stopped.
func pass(ctx context.Context, client, server net.Conn) {
	defer shut(client)
	defer server.Close() //nolint:errcheck // the end
	defer context.AfterFunc(ctx, func() { shut(client); shut(server) })()
	var both sync.WaitGroup
	for _, way := range [][2]net.Conn{{client, server}, {server, client}} {
		both.Go(func() {
			_, _ = io.Copy(way[1], way[0])
			if half, ok := way[1].(interface{ CloseWrite() error }); ok {
				_ = half.CloseWrite()
			} else {
				_ = way[1].Close()
			}
			_ = way[1].SetReadDeadline(time.Now().Add(halfTime)) // a side that is gone looks like one that is done
		})
	}
	both.Wait()
}

// serveInner takes the requests decrypted from a tunnel. Its host is settled: each request must name it.
func (p *Proxy) serveInner(w http.ResponseWriter, r *http.Request) {
	t := r.Context().Value(tunnelKey{}).(*tunnel)
	host, port, err := split(r.Host, 443)
	if err != nil || host != t.host || port != t.port && port != 443 {
		p.Log.Info("refused", "why", "a request for another host than its tunnel's") // no name: it was not checked
		refuse(w, http.StatusMisdirectedRequest, errors.New("the request's host is not the one the connection was opened to"))
		return
	}
	p.serve(w, r, "https", t.host, t.port)
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request, scheme, host string, port uint16) {
	start := time.Now()
	answer := &counter{ResponseWriter: w}
	ctx, end, ok := p.begin(r.Context())
	if !ok { // nothing is looked at, so that nothing can be learnt from a stopped proxy
		p.Log.Info("refused", "why", "stopped")
		refuse(answer, http.StatusForbidden, errStopped)
		return
	}
	defer end()
	if host == TestHost {
		p.selfTest(answer, r)
		return
	}
	rule := p.Rules[host]
	r = r.WithContext(ctx)
	r.URL.Scheme, r.URL.Host = scheme, net.JoinHostPort(host, strconv.Itoa(int(port)))
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		r.URL.Host = bracket(host)
	}
	r.Host = r.URL.Host
	give, err := p.admit(answer, r, rule, host, port)
	defer give()
	// The line is written once the request is judged: a value that is looked for only to hide it from the log would let the
	// sandbox test its guesses without being stopped.
	line := []any{"host", p.shown(host), "port", port, "method", p.shown(method(r.Method)), "url_bytes", len(r.RequestURI)}
	if path := r.URL.EscapedPath(); rule != nil && rule.LogPath && len(path) <= maxURL {
		line = append(line, "path", p.shown(path))
	}
	if err != nil {
		var found *values.Found
		if errors.As(err, &found) {
			p.stop(found)
			line = append(line, "list_line", found.Line, "where", found.Where)
			err = errStopped
		}
		p.Log.Info("refused", append(line, "why", err.Error())...)
		if r.ProtoMajor == 1 && r.ContentLength != 0 {
			w.Header().Set("Connection", "close") // or Go's server waits for the body before it answers
		}
		refuse(answer, http.StatusForbidden, err)
		return
	}
	line = append(line, "sent_bytes", max(r.ContentLength, 0), "held_ms", time.Since(start).Milliseconds())
	// A stop, or a server that ends too soon, breaks the answer with a panic: it is the end of the request, logged too.
	defer func() {
		line = append(line, "status", answer.status, "received_bytes", answer.bytes)
		if answer.cause != nil {
			p.Log.Info("failed", append(line, "why", p.shown(answer.cause.Error()))...)
			return
		}
		p.Log.Info("passed", line...)
	}()
	p.forward.ServeHTTP(answer, r)
}

// shown keeps the forbidden values out of the log.
func (p *Proxy) shown(s string) string {
	if p.Values.Holds(s) {
		return "(holds a forbidden value)"
	}
	return s
}

func bracket(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// method keeps the log to one word: a method is what the sandbox writes there.
func method(m string) string {
	if len(m) > 10 {
		return "other"
	}
	return m
}

// admit applies the rules to a request, and changes it into what may leave. The function it gives back frees the memory of
// the body, at the end of the request.
func (p *Proxy) admit(w http.ResponseWriter, r *http.Request, rule *Rule, host string, port uint16) (func(), error) {
	none := func() {}
	if p.Open && rule == nil {
		return none, nil // plain HTTP, like what passes in a tunnel
	}
	exempt := []string{host} // its own name, in a request to it
	if rule != nil {
		exempt = rule.Services
	}
	// The values come first. After any other refusal, the time that one takes would tell a right guess from a wrong one.
	if rule == nil || !rule.Unchecked {
		if err := p.checkHead(r, exempt); err != nil {
			return none, err
		}
	}
	if err := check(r); err != nil {
		return none, err
	}
	dropHop(r.Header)
	switch {
	case rule == nil && port < 1024 && port != 80 && port != 443:
		return none, errors.New("only the ports 80, 443 and from 1024 speak HTTP")
	case rule == nil:
		return none, admitRead(r)
	case !rule.Plain && (r.URL.Scheme != "https" || port != 443):
		return none, errors.New("this host takes the sandbox's login: only over HTTPS, on port 443")
	}
	r.Header.Del("Expect") // Go's server has answered it
	encoding := strings.Join(r.Header["Content-Encoding"], ",")
	if err := rule.Admit(r); err != nil || rule.Unchecked || r.ContentLength == 0 {
		return none, err
	}
	return p.holdBody(w, r, encoding, exempt)
}

// turn waits for one of the few places to check in, so that a sandbox cannot take every processor.
func (p *Proxy) turn(ctx context.Context) (func(), error) {
	select {
	case p.checks <- struct{}{}:
		return func() { <-p.checks }, nil
	case <-ctx.Done():
		return nil, errStopped
	}
}

func (p *Proxy) checkHead(r *http.Request, exempt []string) error {
	done, err := p.turn(r.Context())
	if err != nil {
		return err
	}
	defer done()
	for where, text := range map[string]string{"host": r.Host, "method": r.Method, "url": r.RequestURI} {
		if err := p.Values.Check(where, []byte(text), exempt...); err != nil {
			return err
		}
	}
	for name, all := range r.Header {
		if err := p.Values.Check("headers", []byte(name+": "+strings.Join(all, "\n")), exempt...); err != nil {
			return err
		}
	}
	return nil
}

// holdBody reads a body whole and checks it.
func (p *Proxy) holdBody(w http.ResponseWriter, r *http.Request, encoding string, exempt []string) (func(), error) {
	large := errors.New("the body is too large to be checked, or was cut")
	size := r.ContentLength
	if size < 0 {
		size = p.MaxBody
	}
	if size > p.MaxBody {
		return func() {}, large
	}
	if err := p.held.take(r.Context(), size); err != nil {
		return func() {}, large
	}
	give := sync.OnceFunc(func() { p.held.give(size) })
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(bodyTime))
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, size))
	_ = control.SetReadDeadline(time.Time{})
	if err != nil {
		return give, large
	}
	p.held.give(size - int64(len(body)))
	size = int64(len(body))
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	done, err := p.turn(r.Context())
	if err != nil {
		return give, err
	}
	defer done()
	return give, p.Values.Body(encoding, body, p.MaxBody, p.Unreadable, exempt...)
}

func (p *Proxy) selfTest(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	value := r.Header.Get("X-Self-Test")
	if p.test == "" || subtle.ConstantTimeCompare([]byte(value), []byte(p.test)) != 1 {
		refuse(w, http.StatusForbidden, errors.New("this is not the self-test's value"))
		return
	}
	p.seen = true
	w.WriteHeader(http.StatusNoContent)
}

func (p *Proxy) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := split(addr, 0)
	if err != nil {
		return nil, err
	}
	return p.dialHost(ctx, host, port)
}

// dialHost connects to a host by an address it has just checked.
func (p *Proxy) dialHost(ctx context.Context, host string, port uint16) (net.Conn, error) {
	addrs, err := p.Side().Resolve(ctx, p.Resolver, host)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, a := range addrs {
		c, err := p.connect(ctx, netip.AddrPortFrom(a, port))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// trust makes the proxy trust other authorities than the system's, for the tests' servers.
func (p *Proxy) trust(roots *x509.CertPool) {
	p.forward.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
}
