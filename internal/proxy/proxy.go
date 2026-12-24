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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/values"
)

// TestHost is a name that no server has: the proxy answers it itself, so the CLI's self-test can see that the sandbox's
// traffic comes through here.
const TestHost = "self-test.keyless-agent-vm.invalid"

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

	mu      sync.Mutex
	stopped bool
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
	p := &Proxy{Config: c, password: sha256.Sum256([]byte(c.Password)), stopped: c.Stopped, tunnels: &tunnels{ready: make(chan net.Conn), closed: make(chan struct{})}}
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
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) { refuse(w, http.StatusBadGateway, err) },
		ErrorLog:     slog.NewLogLogger(slog.DiscardHandler, slog.LevelError), // its lines hold URLs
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
	return p.outer.Serve(l)
}

// Close ends everything at once.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.cut()
	p.stopped = true
	p.mu.Unlock()
	return errors.Join(p.outer.Close(), p.inner.Close())
}

// Resume lifts the stop put by a forbidden value.
func (p *Proxy) Resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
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

func refuse(w http.ResponseWriter, status int, why error) {
	http.Error(w, "keyless-agent-vm: "+why.Error(), status)
}

// serveOuter takes what the sandbox sends to its proxy: plain HTTP requests, and the tunnels of everything else.
func (p *Proxy) serveOuter(w http.ResponseWriter, r *http.Request) {
	_, password, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
	if sum := sha256.Sum256([]byte(password)); subtle.ConstantTimeCompare(sum[:], p.password[:]) != 1 {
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
		refuse(w, http.StatusBadRequest, err)
		return
	}
	ctx, end, ok := p.begin(context.WithoutCancel(r.Context()))
	if !ok {
		refuse(w, http.StatusForbidden, errStopped)
		return
	}
	var server net.Conn
	whole := p.Open && p.Rules[host] == nil && host != TestHost
	if whole {
		if server, err = p.dialHost(ctx, host, port); err != nil {
			end()
			p.log(host, "CONNECT", http.StatusBadGateway, err)
			refuse(w, http.StatusBadGateway, err)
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
		p.log(host, "CONNECT", http.StatusOK, nil)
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
		})
	}
	both.Wait()
}

// serveInner takes the requests decrypted from a tunnel. Its host is settled: each request must name it.
func (p *Proxy) serveInner(w http.ResponseWriter, r *http.Request) {
	t := r.Context().Value(tunnelKey{}).(*tunnel)
	host, port, err := split(r.Host, 443)
	if err != nil || host != t.host || port != t.port && port != 443 {
		refuse(w, http.StatusMisdirectedRequest, errors.New("the request's host is not the one the connection was opened to"))
		return
	}
	p.serve(w, r, "https", t.host, t.port)
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request, scheme, host string, port uint16) {
	start := time.Now()
	rule := p.Rules[host]
	shown := func(s string) string { // the log holds no forbidden value either
		if p.Values.Check("", []byte(s), host) != nil {
			return "(holds a forbidden value)"
		}
		return s
	}
	line := []any{"host", shown(host), "port", port, "method", shown(method(r.Method)), "url_bytes", len(r.RequestURI)}
	if rule != nil && rule.LogPath {
		line = append(line, "path", shown(r.URL.EscapedPath()))
	}
	answer := &counter{ResponseWriter: w}
	ctx, end, ok := p.begin(r.Context())
	if !ok {
		refuse(answer, http.StatusForbidden, errStopped)
		p.Log.Info("refused", append(line, "why", "stopped")...)
		return
	}
	defer end()
	if host == TestHost {
		p.selfTest(answer, r)
		return
	}
	r = r.WithContext(ctx)
	if err := p.admit(rule, r, host, port); err != nil {
		var found *values.Found
		if errors.As(err, &found) {
			p.stop(found)
			line = append(line, "list_line", found.Line, "where", found.Where)
			err = errStopped
		}
		refuse(answer, http.StatusForbidden, err)
		p.Log.Info("refused", append(line, "why", err.Error())...)
		return
	}
	line = append(line, "sent_bytes", max(r.ContentLength, 0), "held_ms", time.Since(start).Milliseconds())
	r.URL.Scheme, r.URL.Host = scheme, net.JoinHostPort(host, strconv.Itoa(int(port)))
	if scheme == "https" && port == 443 || scheme == "http" && port == 80 {
		r.URL.Host = bracket(host)
	}
	r.Host = r.URL.Host
	// A stop, or a server that ends too soon, breaks the answer with this panic: it is the end of the request, logged too.
	defer func() { p.Log.Info("passed", append(line, "status", answer.status, "received_bytes", answer.bytes)...) }()
	p.forward.ServeHTTP(answer, r)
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

// admit applies the rules to a request, and changes it into what may leave.
func (p *Proxy) admit(rule *Rule, r *http.Request, host string, port uint16) error {
	if p.Open && rule == nil {
		return nil // plain HTTP, like what passes in a tunnel
	}
	if port < 1024 && port != 80 && port != 443 {
		return errors.New("only the ports 80, 443 and from 1024 speak HTTP")
	}
	if err := check(r); err != nil {
		return err
	}
	exempt := []string{host} // its own name, in a request to it
	if rule != nil {
		exempt = rule.Services
	}
	if rule == nil || !rule.Unchecked {
		if err := p.Values.Check("host", []byte(r.Host), exempt...); err != nil {
			return err
		}
		if err := p.Values.Check("url", []byte(r.RequestURI), exempt...); err != nil {
			return err
		}
		for name, all := range r.Header {
			if err := p.Values.Check("headers", []byte(name+": "+strings.Join(all, "\n")), exempt...); err != nil {
				return err
			}
		}
	}
	if rule == nil {
		return admitRead(r)
	}
	r.Header.Del("Expect") // Go's server has answered it
	if rule.Unchecked || r.ContentLength == 0 {
		return rule.Admit(r)
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, p.MaxBody))
	if err != nil {
		return errors.New("the body is too large to be checked, or was cut")
	}
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	if err := p.Values.Body(strings.Join(r.Header["Content-Encoding"], ","), body, p.MaxBody, p.Unreadable, exempt...); err != nil {
		return err
	}
	return rule.Admit(r)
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

func (p *Proxy) log(host, method string, status int, err error) {
	line := []any{"host", host, "method", method, "status", status}
	if err != nil {
		p.Log.Info("refused", append(line, "why", err.Error())...)
		return
	}
	p.Log.Info("passed", line...)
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
