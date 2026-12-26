package proxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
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
	"sync/atomic"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/values"
)

// TestHost is a name that no server has: the proxy answers it itself, so the CLI's self-test can see that the sandbox's
// traffic comes through here.
const TestHost = "self-test.keyless-agent-vm.invalid"

const (
	maxConns  = 500                    // from the sandbox, open at one time
	maxFlying = 250                    // requests and tunnels at work
	maxQueue  = 250                    // more of them that wait for a place: what each has sent already is kept in memory
	maxAnswer = 64 << 10               // bytes of an answer's headers, which take many times that once read
	bodyTime  = 5 * time.Minute        // to receive a body that is held
	halfTime  = 5 * time.Minute        // without a byte, in a tunnel with one side done
	maxOut    = 600                    // connections to servers: of those at work, the idle ones, and what Go's client goes on with after its request left
	dialTime  = 30 * time.Second       // to connect to a host, all its addresses included
	nextDial  = 300 * time.Millisecond // before a host's next address is tried too
	maxDials  = 4                      // of a host's addresses, tried at one time: a hostile name can have hundreds

	maxStreams = 32       // requests at one time in an HTTP/2 connection
	maxAhead   = 64 << 10 // bytes received of each before they are read. HTTP/2 lets a client send as many before it knows the limit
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
	forward *httputil.ReverseProxy
	outer   *http.Server // what the sandbox speaks to
	inner   *http.Server // what is in the tunnels it opens, decrypted
	tunnels *tunnels
	connect func(context.Context, netip.AddrPort) (net.Conn, error)

	held    *budget       // by the bodies being checked or sent
	flying  chan struct{} // the requests and tunnels at work at one time
	queue   chan struct{} // those that wait for a place there
	out     chan struct{} // the connections to servers, from the first try to their end
	unpacks chan struct{} // the pushes unpacked at one time: one, since it takes a few hundred megabytes
	checks  chan struct{} // the heads and bodies checked at one time, one of which can be a push: each can take a processor for a while
	wait    time.Duration // halfTime, but in the tests

	repeats sync.Mutex
	last    map[string]time.Time // when a refusal was logged
	more    map[string]int       // those since then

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
		Config: c, stopped: c.Stopped,
		tunnels: &tunnels{ready: make(chan net.Conn), closed: make(chan struct{})},
		held:    &budget{left: 4 * c.MaxBody, freed: make(chan struct{})},
		flying:  make(chan struct{}, maxFlying), queue: make(chan struct{}, maxQueue), out: make(chan struct{}, maxOut), checks: make(chan struct{}, max(2, runtime.NumCPU()/4)), unpacks: make(chan struct{}, 1), wait: halfTime,
	}
	p.running, p.cut = context.WithCancel(context.Background())
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	p.connect = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", to.String())
	}
	quiet := slog.NewLogLogger(slog.DiscardHandler, slog.LevelError) // its lines hold URLs
	p.forward = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL.RawQuery = r.In.URL.RawQuery }, // sent as it was checked
		Transport: &http.Transport{
			// No Proxy: the settings of my machine do not count here.
			DialContext: p.dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, DisableCompression: true,
			TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConns: 100, MaxIdleConnsPerHost: 10,
			MaxResponseHeaderBytes: maxAnswer,
		},
		FlushInterval: -1, // each piece of an answer is passed on as it comes
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Alt-Svc")                            // another way to the server, not through here
			if r.StatusCode == http.StatusSwitchingProtocols { // Go's proxy leaves it open when nobody asked for it
				body := r.Body
				context.AfterFunc(r.Request.Context(), func() { _ = body.Close() })
			}
			if rule := p.Rules[r.Request.URL.Hostname()]; rule != nil && rule.Answer != nil {
				if err := rule.Answer(r); err != nil {
					return refusal{err}
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.(*counter).cause = err
			if w.(*counter).ctx.Err() != nil { // the same words as for a value: a request that a stop overtakes tells nothing
				refuse(w, r, http.StatusForbidden, errStopped)
				return
			}
			refuse(w, r, http.StatusBadGateway, forSandbox(err))
		},
		ErrorLog: quiet,
	}
	p.outer = &http.Server{Handler: http.HandlerFunc(p.serveOuter), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: quiet}
	p.inner = &http.Server{
		// The connection has room for all its requests: the uploads that wait for memory would block those that have it.
		HTTP2:   &http.HTTP2Config{MaxConcurrentStreams: maxStreams, MaxReceiveBufferPerStream: maxAhead, MaxReceiveBufferPerConnection: maxStreams * maxAhead},
		Handler: http.HandlerFunc(p.serveInner), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: quiet,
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
	return p.outer.Serve(&limited{Listener: l, slots: make(chan struct{}, maxConns), done: make(chan struct{})})
}

// Close ends everything at once.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.cut()
	p.closed = true
	p.mu.Unlock()
	return errors.Join(p.outer.Close(), p.inner.Close())
}

// Resume lifts the stop put by a forbidden value.
func (p *Proxy) Resume() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped && !p.closed { // running stays cut in one that is closed
		p.stopped = false
		p.running, p.cut = context.WithCancel(context.Background())
	}
}

func (p *Proxy) stop(f *values.Found) {
	p.mu.Lock()
	first := !p.stopped && !p.closed
	p.stopped = true
	p.cut()
	p.mu.Unlock()
	if first && p.OnStop != nil {
		p.OnStop(f)
	}
}

// Stopped says whether a forbidden value closed the proxy.
func (p *Proxy) Stopped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopped
}

// Closed says whether Close was called.
func (p *Proxy) Closed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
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

// begin waits for a place, then gives the context of a request or a tunnel, or errStopped while the sandbox is stopped, or
// errBusy when too many wait already.
func (p *Proxy) begin(ctx context.Context) (context.Context, context.CancelFunc, error) {
	select {
	case p.flying <- struct{}{}:
	default:
		select {
		case p.queue <- struct{}{}:
		default:
			return nil, nil, errBusy
		}
		defer func() { <-p.queue }()
		select {
		case p.flying <- struct{}{}:
		case <-ctx.Done():
			return nil, nil, errStopped
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.closed {
		<-p.flying
		return nil, nil, errStopped
	}
	// A child of running: when stop returns, it is ended already. The other way round, it would end a moment later.
	run, cancel := context.WithCancel(p.running)
	unlink := context.AfterFunc(ctx, cancel)
	return both{run, ctx}, sync.OnceFunc(func() { unlink(); cancel(); <-p.flying }), nil
}

// badHost is logged instead of the error of split, which can hold what was sent.
const badHost = "a host or a port that cannot be read"

// repeated logs a refusal that costs nothing to whoever is refused: the first one, then a count now and then. A line for each
// would push out of the log what came before.
func (p *Proxy) repeated(why string) {
	p.repeats.Lock()
	defer p.repeats.Unlock()
	if p.last == nil {
		p.last, p.more = map[string]time.Time{}, map[string]int{}
	}
	if time.Since(p.last[why]) < 10*time.Second {
		p.more[why]++
		return
	}
	p.Log.Info("refused", "why", why, "not_logged_before", p.more[why])
	p.last[why], p.more[why] = time.Now(), 0
}

// turnAway answers a request that begin refused.
func (p *Proxy) turnAway(w http.ResponseWriter, r *http.Request, why error) {
	if errors.Is(why, errBusy) {
		p.repeated("too many requests at one time")
		refuse(w, r, http.StatusServiceUnavailable, why)
		return
	}
	p.repeated("stopped")
	refuse(w, r, http.StatusForbidden, why)
}

// both ends with a stop and holds the values of the request, which Go's server and proxy look up.
type both struct {
	context.Context
	request context.Context
}

func (b both) Value(key any) any {
	if v := b.Context.Value(key); v != nil {
		return v
	}
	return b.request.Value(key)
}

var errBusy = errors.New("this sandbox has too many requests at one time: try again when some have ended")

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
	return errors.New("the server was not found, cannot be reached, ended the connection or sent too many headers")
}

func refuse(w http.ResponseWriter, r *http.Request, status int, why error) {
	refuseBy(nil, w, r, status, why)
}

func refuseBy(rule *Rule, w http.ResponseWriter, r *http.Request, status int, why error) {
	if r.ProtoMajor == 1 && r.ContentLength != 0 {
		w.Header().Set("Connection", "close") // or Go's server waits for the body before it answers
	}
	text := "keyless-agent-vm: " + why.Error()
	if rule != nil && rule.Refusal != nil {
		var body []byte
		if h, ok := r.Body.(*heldBody); ok {
			body = h.all
		}
		if own, kind, answer := rule.Refusal(r, body, text); own != 0 {
			w.Header().Set("Content-Type", kind)
			w.WriteHeader(own)
			_, _ = w.Write(answer)
			return
		}
	}
	http.Error(w, text, status)
}

// heldBody is a body that was read whole.
type heldBody struct {
	io.Reader
	all []byte
}

func (*heldBody) Close() error { return nil }

// serveOuter takes what the sandbox sends to its proxy: plain HTTP requests, and the tunnels of everything else.
func (p *Proxy) serveOuter(w http.ResponseWriter, r *http.Request) {
	_, password, _ := (&http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}).BasicAuth()
	if subtle.ConstantTimeCompare([]byte(password), []byte(p.Password)) != 1 { // its length is no secret
		p.repeated("no password of the sandbox")
		w.Header().Set("Proxy-Authenticate", `Basic realm="keyless-agent-vm"`)
		refuse(w, r, http.StatusProxyAuthRequired, errors.New("this proxy is for its own sandbox"))
		return
	}
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" {
		p.repeated("not a request to a proxy")
		refuse(w, r, http.StatusBadRequest, errors.New("this is a proxy: it takes the full URL of a plain HTTP request, or CONNECT"))
		return
	}
	host, port, err := split(r.URL.Host, 80)
	if err != nil {
		p.repeated(badHost)
		refuse(w, r, http.StatusBadRequest, err)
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
	if a, err := parseAddr(host); err == nil {
		return a.Unmap().String(), port, nil
	}
	name, err := hostName(host)
	return name, port, err
}

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := split(r.Host, 443)
	if err != nil {
		p.repeated(badHost)
		refuse(w, r, http.StatusBadRequest, err)
		return
	}
	ctx, end, err := p.begin(context.WithoutCancel(r.Context()))
	if err != nil {
		p.turnAway(w, r, err)
		return
	}
	var server net.Conn
	whole := p.Open && p.Rules[host] == nil && host != TestHost
	if whole {
		if server, err = p.dialHost(ctx, host, port); err != nil {
			end()
			p.Log.Info("failed", "host", p.shown(host), "port", port, "method", "CONNECT", "why", p.shown(err.Error()))
			refuse(w, r, http.StatusBadGateway, forSandbox(err))
			return
		}
	}
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		if server != nil {
			shut(server)
		}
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
		start := time.Now()
		sent, received := pass(ctx, client, server, p.wait)
		end()
		p.Log.Info("ended", "host", p.shown(host), "port", port, "method", "CONNECT", "sent_bytes", sent, "received_bytes", received, "open_ms", time.Since(start).Milliseconds())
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

// pass copies both ways until both sides end, one stays silent for wait after the other ended, or the sandbox is stopped. It
// gives the bytes that each side was sent.
func pass(ctx context.Context, client, server net.Conn, wait time.Duration) (sent, received int64) {
	defer shut(client)
	defer shut(server)
	defer context.AfterFunc(ctx, func() { shut(client); shut(server) })()
	var both sync.WaitGroup
	var half atomic.Bool // one side is done
	var copied [2]int64
	for i, way := range [][2]net.Conn{{client, server}, {server, client}} {
		both.Go(func() {
			copied[i], _ = io.Copy(way[1], &patient{way[0], &half, wait})
			if side, ok := way[1].(interface{ CloseWrite() error }); ok {
				_ = side.CloseWrite()
			} else {
				_ = way[1].Close()
			}
			half.Store(true)
			_ = way[1].SetReadDeadline(time.Now().Add(wait)) // a side that is gone looks like one that is done
		})
	}
	both.Wait()
	return copied[0], copied[1]
}

// serveInner takes the requests decrypted from a tunnel. Its host is settled: each request must name it.
func (p *Proxy) serveInner(w http.ResponseWriter, r *http.Request) {
	t := r.Context().Value(tunnelKey{}).(*tunnel)
	host, port, err := split(r.Host, 443)
	if err != nil || host != t.host || port != t.port && port != 443 {
		p.repeated("a request for another host than its tunnel's") // no name: it was not checked
		refuse(w, r, http.StatusMisdirectedRequest, errors.New("the request's host is not the one the connection was opened to"))
		return
	}
	p.serve(w, r, "https", t.host, t.port)
}

func (p *Proxy) serve(w http.ResponseWriter, r *http.Request, scheme, host string, port uint16) {
	start := time.Now()
	answer := &counter{ResponseWriter: w}
	ctx, end, err := p.begin(r.Context())
	if err != nil { // nothing is looked at, so that nothing can be learnt from a stopped proxy
		p.turnAway(answer, r, err)
		return
	}
	defer end()
	answer.ctx, answer.end, answer.wait = ctx, end, p.wait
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
	if r.URL.Path == "" && r.URL.Opaque == "" {
		r.URL.Path = "/" // http://example.com is http://example.com/
	}
	urls := fullURLs(r, host, port)
	if rule != nil && rule.Ended != nil {
		defer rule.Ended(r)
	}
	give, asks, err := p.admit(answer, r, rule, host, port)
	defer give()
	var found *values.Found
	if errors.As(err, &found) {
		p.stop(found) // before anything else
	} else if ctx.Err() != nil {
		p.Log.Info("refused", "why", "stopped, or left by the client")
		refuse(answer, r, http.StatusForbidden, errStopped)
		return
	}
	// The line is written once the request is judged: a value that is looked for only to hide it from the log would let the
	// sandbox test its guesses without being stopped.
	line := []any{"host", p.shown(host), "port", port, "method", p.shown(method(r.Method)), "url_bytes", len(r.RequestURI)}
	if path := r.URL.EscapedPath(); rule != nil && rule.LogPath && len(path) <= maxURL {
		whole, shown := p.Values.Holds(urls), p.shown(path) // both each time: see Holds
		if whole {                                          // a value can be over the host and the path, which the log shows apart
			shown = hidden
		}
		line = append(line, "path", shown)
	}
	if asks != "" {
		line = append(line, "asks", p.shown(asks))
	}
	if err != nil {
		if found != nil {
			line = append(line, "list_line", found.Line, "where", found.Where)
			err = errStopped
		}
		p.Log.Info("refused", append(line, "why", p.shown(err.Error()))...)
		refuseBy(rule, answer, r, http.StatusForbidden, err)
		return
	}
	line = append(line, "held_ms", time.Since(start).Milliseconds())
	r.Body = &meter{r.Body, &answer.sent} // the length a client gives is not always there
	// A stop, or a server that ends too soon, breaks the answer with a panic: it is the end of the request, logged too.
	defer func() {
		line = append(line, "sent_bytes", answer.sent.Load(), "status", answer.status, "received_bytes", answer.bytes.Load())
		if answer.cause != nil {
			p.Log.Info("failed", append(line, "why", p.shown(answer.cause.Error()))...)
			return
		}
		p.Log.Info("passed", line...)
	}()
	p.forward.ServeHTTP(answer, r)
}

const hidden = "(holds a forbidden value)"

// shown keeps the forbidden values out of the log.
func (p *Proxy) shown(s string) string {
	if p.Values.Holds(s) {
		return hidden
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
// the body, at the end of the request. asks is what the rule says of the body.
func (p *Proxy) admit(w http.ResponseWriter, r *http.Request, rule *Rule, host string, port uint16) (give func(), asks string, err error) {
	none := func() {}
	if p.Open && rule == nil {
		return none, "", nil // plain HTTP, like what passes in a tunnel
	}
	exempt := []string{host} // its own name, in a request to it
	if rule != nil {
		exempt = rule.Services
	}
	// The values come first. After any other refusal, the time that one takes would tell a right guess from a wrong one.
	if rule == nil || !rule.Unchecked {
		if err := p.checkHead(r, fullURLs(r, host, port), exempt); err != nil {
			return none, "", err
		}
	}
	if err := check(r); err != nil {
		return none, "", err
	}
	dropHop(r.Header)
	switch {
	case (rule == nil || rule.Plain) && port < 1024 && port != 80 && port != 443:
		return none, "", errors.New("only the ports 80, 443 and from 1024 speak HTTP")
	case rule == nil:
		return none, "", AdmitRead(r)
	case !rule.Plain && (r.URL.Scheme != "https" || port != 443):
		return none, "", errors.New("this host takes the sandbox's login: only over HTTPS, on port 443")
	}
	r.Header.Del("Expect") // Go's server has answered it
	encoding := strings.Join(r.Header["Content-Encoding"], ",")
	if err := rule.Admit(r); err != nil || rule.Unchecked && rule.Body == nil {
		return none, "", err
	}
	if r.ContentLength == 0 {
		if rule.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			asks, err = rule.Body(r, nil)
		}
		return none, asks, err
	}
	return p.holdBody(w, r, rule, encoding, exempt)
}

// turn waits for one of the few places to check in, so that a sandbox cannot take every processor.
func (p *Proxy) turn(ctx context.Context) (func(), error) {
	select {
	case p.checks <- struct{}{}:
		if ctx.Err() != nil { // both were ready: nothing is compared after a stop
			<-p.checks
			return nil, errStopped
		}
		return func() { <-p.checks }, nil
	case <-ctx.Done():
		return nil, errStopped
	}
}

// fullURLs gives a request's URL as one text, with its port and without: in a tunnel, the host and the path come apart.
func fullURLs(r *http.Request, host string, port uint16) string {
	var all strings.Builder
	for _, to := range []string{bracket(host), net.JoinHostPort(host, strconv.Itoa(int(port)))} {
		all.WriteString(r.URL.Scheme + "://" + to + r.URL.RequestURI() + "\n")
	}
	return all.String()
}

func (p *Proxy) checkHead(r *http.Request, urls string, exempt []string) error {
	done, err := p.turn(r.Context())
	if err != nil {
		return err
	}
	defer done()
	for _, part := range [][2]string{{"host", r.Host}, {"method", r.Method}, {"url", r.RequestURI}, {"url", urls}} {
		if err := p.Values.Check(part[0], []byte(part[1]), exempt...); err != nil {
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

const (
	// maxWhole is the largest content that is checked in one piece, once decompressed: it takes about 12 times its size in
	// memory.
	maxWhole = 20 << 20
	// unpacked is how many times its largest body the proxy unpacks to check it: a push of text takes 3 to 10 times its size.
	unpacked = 10
)

// holdBody reads a body whole and checks it: against the forbidden values, unless the rule is Unchecked, then by the rule.
func (p *Proxy) holdBody(w http.ResponseWriter, r *http.Request, rule *Rule, encoding string, exempt []string) (_ func(), asks string, _ error) {
	large := errors.New("the body is too large to be checked, or was cut")
	size := r.ContentLength
	if size < 0 {
		size = p.MaxBody
	}
	if size > p.MaxBody {
		return func() {}, "", large
	}
	if err := p.held.take(r.Context(), size); err != nil {
		return func() {}, "", large
	}
	give := sync.OnceFunc(func() { p.held.give(size) })
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(bodyTime))
	ended := make(chan struct{})
	waiting := context.AfterFunc(r.Context(), func() {
		defer close(ended)
		_ = control.SetReadDeadline(time.Unix(1, 0)) // a stop does not wait for the rest of the body
	})
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, size))
	if waiting() {
		_ = control.SetReadDeadline(time.Time{})
	} else {
		<-ended
	}
	if err != nil {
		return give, "", large
	}
	p.held.give(size - int64(len(body)))
	size = int64(len(body))
	r.Body, r.ContentLength, r.TransferEncoding = &heldBody{bytes.NewReader(body), body}, size, nil
	var unpack Unpack
	if rule.Parts != nil && !rule.Unchecked {
		unpack = rule.Parts(r)
	}
	if unpack != nil {
		select {
		case p.unpacks <- struct{}{}:
			defer func() { <-p.unpacks }()
		case <-r.Context().Done():
			return give, "", errStopped
		}
	}
	done, err := p.turn(r.Context())
	if err != nil {
		return give, "", err
	}
	defer done()
	limit := min(p.MaxBody, maxWhole)
	if rule.Unchecked {
		limit = p.MaxBody // it is only read
	}
	switch {
	case unpack != nil:
		effort := p.Values.Effort(p.MaxBody) // for all the parts: each small one could take a second
		err = unpack(body, unpacked*p.MaxBody, func(what string, content []byte) error {
			if r.Context().Err() != nil {
				return errStopped
			}
			err := p.Values.Part(effort, content, p.Unreadable, exempt...)
			var found *values.Found
			if errors.As(err, &found) {
				found.Where = what
			}
			return err
		})
	case size > limit:
		return give, "", large
	case rule.Unchecked:
	default:
		err = p.Values.Body(encoding, body, limit, p.Unreadable, exempt...)
	}
	if err != nil || rule.Body == nil {
		return give, "", err
	}
	plain := body
	if unpack == nil {
		if plain, err = values.Decompress(encoding, body, limit); err != nil {
			return give, "", err
		}
	}
	asks, err = rule.Body(r, plain)
	return give, asks, err
}

func (p *Proxy) selfTest(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	value := r.Header.Get("X-Self-Test")
	if p.test == "" || subtle.ConstantTimeCompare([]byte(value), []byte(p.test)) != 1 {
		refuse(w, r, http.StatusForbidden, errors.New("this is not the self-test's value"))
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

// dialHost connects to a host by an address it has just checked. One that does not answer does not hold up the next ones:
// the first connection made is kept.
func (p *Proxy) dialHost(ctx context.Context, host string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTime)
	defer cancel()
	p.mu.Lock()
	running := p.running
	p.mu.Unlock()
	defer context.AfterFunc(running, cancel)() // a stop ends it too
	select {
	case p.out <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	free, kept := sync.OnceFunc(func() { <-p.out }), false
	defer func() {
		if !kept {
			free()
		}
	}()
	addrs, err := p.Side().Resolve(ctx, p.Resolver, host)
	if err != nil {
		return nil, err
	}
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result)
	try := func(a netip.Addr) {
		c, err := p.connect(ctx, netip.AddrPortFrom(a, port))
		select {
		case results <- result{c, err}:
		case <-ctx.Done():
			if err == nil {
				_ = c.Close() // another one was kept
			}
		}
	}
	var errs []error
	next := time.After(0)
	for trying := 0; trying+len(addrs) > 0; {
		select {
		case <-next:
			go try(addrs[0])
			trying, addrs, next = trying+1, addrs[1:], nil
			if len(addrs) > 0 && trying < maxDials {
				next = time.After(nextDial)
			}
		case r := <-results:
			if r.err == nil {
				kept = true
				return &slot{r.conn, free}, nil
			}
			trying, errs = trying-1, append(errs, r.err)
			if len(addrs) > 0 {
				next = time.After(0)
			}
		case <-ctx.Done():
			return nil, errors.Join(append(errs, ctx.Err())...)
		}
	}
	return nil, errors.Join(errs...)
}
