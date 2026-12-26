package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/values"
)

const (
	password = "a-password-of-the-tests-only-0123456789"
	value    = "zone-of-tests"
)

// lab is a proxy, a sandbox's client and the internet it reaches: one server that answers for every name.
type lab struct {
	*Proxy
	t      *testing.T
	addr   string
	roots  *x509.CertPool // what the sandbox trusts
	client *http.Client
	log    *safe
	stops  chan *values.Found

	refusal string // the text of the last one that raw got

	mu  sync.Mutex
	got []*http.Request // what the servers received, bodies read
}

// safe is a buffer for the log, which several requests write.
type safe struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safe) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(b)
}

func (s *safe) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (l *lab) received() []*http.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	got := l.got
	l.got = nil
	return got
}

func newLab(t *testing.T, change func(*Config)) *lab {
	t.Helper()
	l := &lab{t: t, log: &safe{}, stops: make(chan *values.Found, 10)}
	server := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		l.mu.Lock()
		l.got = append(l.got, r)
		l.mu.Unlock()
		w.Header().Set("Alt-Svc", `h3=":443"`)
		if r.URL.Path == "/headers" {
			lines, _ := strconv.Atoi(r.URL.RawQuery)
			for i := range lines {
				w.Header().Set(fmt.Sprintf("X-%d", i), strings.Repeat("a", 100))
			}
		}
		if r.URL.Path == "/stream" {
			for i := range 3 {
				_, _ = fmt.Fprintf(w, "data: %d\n\n", i)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}
			return
		}
		_, _ = fmt.Fprintf(w, "%s %s", r.Method, r.Host) //nolint:gosec // a test server that says what it was asked
	}
	plain := httptest.NewServer(http.HandlerFunc(server))
	secure := httptest.NewUnstartedServer(http.HandlerFunc(server))
	secure.EnableHTTP2 = true
	secure.StartTLS()
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)

	list, err := values.Parse(strings.NewReader(value + "\tdns\nhome.example.com\thome.example.com\nforge.example.com\tforge.example.com\nexample.com/our-team\nexample.com:8081/this\nexample.com:443/that\nhttps://example.com/those\n"))
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := NewAuthority("dev")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := LoadAuthority(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	all := fake{"example.com.": {public}, "write.example.com.": {public}, "mcp.example.com.": {public}, "api.example.com.": {public}, "model.example.com.": {public},
		"home.example.com.": {public}, "forge.example.com.": {public}, "inside.example.com.": {v4(127, 0, 0, 1)}, "self.example.com.": {public}}
	c := Config{
		Password: password, Authority: authority, Side: func() Side { return side }, Resolver: all, Values: list, MaxBody: 10_000,
		Log: slog.New(slog.NewJSONHandler(l.log, nil)), OnStop: func(f *values.Found) { l.stops <- f },
		Rules: map[string]*Rule{
			"write.example.com": WriteHost("write.example.com", false), "mcp.example.com": WriteHost("mcp.example.com", true),
			"forge.example.com": WriteHost("forge.example.com", false),
			"api.example.com": {Services: []string{"dns"}, LogPath: true, Admit: func(r *http.Request) error {
				r.Header.Del("Cookie")
				r.Header.Set("Authorization", "Bearer sandbox")
				return nil
			}},
			"model.example.com": {Unchecked: true, Admit: func(r *http.Request) error { r.Header.Set("X-Api-Key", "sandbox"); return nil }},
		},
	}
	if change != nil {
		change(&c)
	}
	if l.Proxy, err = New(c); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(secure.Certificate())
	l.trust(pool)
	l.forward.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com" // the test server's certificate
	l.connect = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		if to.Addr() != public {
			t.Errorf("the proxy connects to %s", to)
			return nil, errors.New("the test reached for another address")
		}
		where := secure.Listener.Addr().String()
		if to.Port() == 80 {
			where = plain.Listener.Addr().String()
		}
		return new(net.Dialer).DialContext(ctx, "tcp", where)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go l.Serve(listener) //nolint:errcheck // it ends with Close
	t.Cleanup(func() { _ = l.Close() })
	l.addr = listener.Addr().String()
	l.roots = x509.NewCertPool()
	l.roots.AppendCertsFromPEM(cert)
	l.client = l.clientOf(password, true)
	return l
}

// trust makes the proxy trust other authorities than the system's, for the tests' servers.
func (p *Proxy) trust(roots *x509.CertPool) {
	p.forward.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
}

func (l *lab) clientOf(password string, http2 bool) *http.Client {
	at := &url.URL{Scheme: "http", Host: l.addr, User: url.UserPassword("sandbox", password)}
	transport := &http.Transport{Proxy: http.ProxyURL(at), TLSClientConfig: &tls.Config{RootCAs: l.roots}, ForceAttemptHTTP2: http2, DisableCompression: true}
	l.t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// send gives the status and the body of an answer; 0 when there was none.
func (l *lab) send(method, to, body string, headers ...string) (int, string) {
	l.t.Helper()
	var b io.Reader
	if body != "" {
		b = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(l.t.Context(), method, to, b)
	if err != nil {
		l.t.Fatal(err)
	}
	for pair := range slices.Chunk(headers, 2) {
		r.Header.Add(pair[0], pair[1])
	}
	answer, err := l.client.Do(r)
	if err != nil {
		return 0, err.Error()
	}
	defer answer.Body.Close() //nolint:errcheck // only read
	text, _ := io.ReadAll(answer.Body)
	if answer.Header.Get("Alt-Svc") != "" {
		l.t.Error("Alt-Svc reached the sandbox")
	}
	return answer.StatusCode, string(text)
}

func TestReads(t *testing.T) {
	l := newLab(t, nil)
	for _, http2 := range []bool{true, false} {
		l.client = l.clientOf(password, http2)
		for _, scheme := range []string{"http", "https"} {
			status, body := l.send("GET", scheme+"://example.com/a?b=%2Fc;d", "", "Authorization", "Bearer x", "Accept-Encoding", "br", "Range", "bytes=0-3")
			if status != 200 || body != "GET example.com" {
				t.Errorf("%s: %d %s", scheme, status, body)
			}
			got := l.received()
			if len(got) != 1 {
				t.Fatalf("%s: %d requests", scheme, len(got))
			}
			r := got[0]
			if r.RequestURI != "/a?b=%2Fc;d" || r.Header.Get("Range") == "" || r.Header.Get("Accept-Encoding") != "br" || r.Header.Get("Authorization") != "Bearer x" {
				t.Errorf("%s: changed on its way: %s %v", scheme, r.RequestURI, r.Header)
			}
			for name := range r.Header {
				if strings.HasPrefix(name, "Proxy-") || strings.HasPrefix(name, "X-Forwarded") {
					t.Errorf("%s: %s reached the server", scheme, name)
				}
			}
		}
	}
	if status, _ := l.send("HEAD", "https://example.com/", ""); status != 200 {
		t.Errorf("HEAD: %d", status)
	}
}

func TestReadsRefused(t *testing.T) {
	l := newLab(t, nil)
	for name, c := range map[string][]string{
		"POST":            {"POST", "https://example.com/", "x"},
		"an empty POST":   {"POST", "https://example.com/", ""},
		"PUT, plain HTTP": {"PUT", "http://example.com/", "x"},
		"OPTIONS":         {"OPTIONS", "https://example.com/", ""},
		"a GET with body": {"GET", "https://example.com/", "x"},
		"a WebSocket":     {"GET", "https://example.com/", "", "Connection", "Upgrade", "Upgrade", "websocket"},
		"Expect":          {"GET", "http://example.com/", "", "Expect", "100-continue"},
		"a long URL":      {"GET", "https://example.com/" + strings.Repeat("a", maxURL), ""},
		"large headers":   {"GET", "https://example.com/", "", "X-A", strings.Repeat("a", 5000), "X-B", strings.Repeat("b", 5000)},
		"a low port":      {"GET", "http://example.com:25/", ""},
	} {
		if name == "a WebSocket" {
			l.client = l.clientOf(password, false)
		}
		if status, body := l.send(c[0], c[1], c[2], c[3:]...); status != 403 {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	for name, to := range map[string]string{
		"my machine": "http://127.0.0.1/", "my machine, named": "https://inside.example.com/", "in IPv6": "https://[::1]/", "as a number": "http://2130706433/",
		"mapped": "http://[::ffff:127.0.0.1]/", "a local name": "http://router/", "no such name": "https://nowhere.example.com/", "every address": "http://0.0.0.0/",
	} {
		if status, body := l.send("GET", to, ""); status == 200 || status == 0 && !strings.Contains(body, "Bad") {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	if got := l.received(); len(got) > 0 {
		t.Errorf("%d requests left all the same, the first %s %s", len(got), got[0].Method, got[0].RequestURI)
	}
	if l.stopped {
		t.Error("the sandbox is stopped with no value found")
	}
}

func TestWriteHosts(t *testing.T) {
	l := newLab(t, nil)
	git := []string{"Content-Type", "application/x-git-upload-pack-request", "Git-Protocol", "version=2", "Mcp-Session-Id", "attacker", "Private-Token", "attacker", "Cookie", "a=b", "Authorization", "Basic x"}
	for name, c := range map[string]struct {
		args []string
		ok   bool
	}{
		"git's fetch":               {append([]string{"POST", "https://write.example.com/a/b.git/git-upload-pack", "0032want"}, git...), true},
		"a read":                    {[]string{"GET", "https://write.example.com/x", "", "Private-Token", "attacker"}, true},
		"git's push":                {append([]string{"POST", "https://write.example.com/a/b.git/git-receive-pack", "0032want"}, git...), false},
		"a fetch with a query":      {append([]string{"POST", "https://write.example.com/a/b.git/git-upload-pack?private_token=x", "0032want"}, git...), false},
		"another type":              {[]string{"POST", "https://write.example.com/git-upload-pack", "x", "Content-Type", "text/plain"}, false},
		"DELETE":                    {[]string{"DELETE", "https://write.example.com/x", ""}, false},
		"PUT where any is open":     {[]string{"PUT", "https://mcp.example.com/x", "x"}, false},
		"MCP's POST":                {[]string{"POST", "https://mcp.example.com/mcp", `{"a":1}`, "Mcp-Session-Id", "1", "Mcp-Param-X", "2", "X-Other", "3"}, true},
		"MCP's DELETE":              {[]string{"DELETE", "https://mcp.example.com/mcp", "", "Mcp-Session-Id", "1"}, true},
		"a body that is not text":   {[]string{"POST", "https://mcp.example.com/mcp", "\x89PNG\x00"}, false},
		"a body over the limit":     {[]string{"POST", "https://mcp.example.com/mcp", strings.Repeat("a", 10_001)}, false},
		"a write in plain HTTP too": {append([]string{"POST", "http://write.example.com/a.git/git-upload-pack", "0032want"}, git...), true},
	} {
		status, body := l.send(c.args[0], c.args[1], c.args[2], c.args[3:]...)
		got := l.received()
		if (status == 200) != c.ok || (len(got) == 1) != c.ok || !c.ok && status != 403 {
			t.Errorf("%s: %d %s, %d received", name, status, body, len(got))
			continue
		}
		if !c.ok {
			continue
		}
		if sent, _ := io.ReadAll(got[0].Body); string(sent) != c.args[2] {
			t.Errorf("%s: the body became %q", name, sent)
		}
		for _, h := range []string{"Private-Token", "Cookie", "Authorization", "X-Other", "Mcp-Session-Id"} {
			if got[0].Header.Get(h) != "" && (h != "Mcp-Session-Id" || strings.HasPrefix(name, "git")) {
				t.Errorf("%s: %s left", name, h)
			}
		}
		if name == "MCP's POST" && (got[0].Header.Get("Mcp-Session-Id") == "" || got[0].Header.Get("Mcp-Param-X") == "") {
			t.Errorf("MCP's headers were dropped: %v", got[0].Header)
		}
	}
}

func TestIdentity(t *testing.T) {
	l := newLab(t, nil)
	if status, _ := l.send("POST", "https://api.example.com/zones", "for "+value, "Authorization", "Bearer attacker", "Cookie", "a=b"); status != 200 {
		t.Errorf("a value sent to the service it identifies: %d", status)
	}
	got := l.received()
	if len(got) != 1 || got[0].Header.Get("Authorization") != "Bearer sandbox" || got[0].Header.Get("Cookie") != "" {
		t.Fatalf("not the sandbox's login: %v", got)
	}
	if status, _ := l.send("POST", "https://model.example.com/v1", "a talk about "+value+"\x00"); status != 200 {
		t.Errorf("a provider's request: %d", status)
	}
	if status, _ := l.send("GET", "https://model.example.com/"+value, "", "X-A", value); status != 200 {
		t.Errorf("a provider's read: %d", status)
	}
	if _, answer := l.raw("GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\nAUTH\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"); answer != 403 {
		t.Errorf("a chunked read on a host with a rule: %v", answer)
	}
	if status, _ := l.send("GET", "https://forge.example.com/", ""); status != 200 {
		t.Errorf("a host of mine in network.write: %d", status)
	}
	if status, _ := l.send("GET", "https://home.example.com/", ""); status != 200 {
		t.Errorf("a host's own name, in a request to it: %d", status)
	}
	if out := l.log.String(); !strings.Contains(out, `"path":"/zones"`) || strings.Contains(out, "/v1") || strings.Contains(out, "Bearer") || strings.Contains(out, value) {
		t.Errorf("the log: %s", out)
	}
}

func TestForbiddenValue(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("see " + strings.ToUpper(value)))
	for name, c := range map[string][]string{
		"in a URL":           {"GET", "https://example.com/?q=" + value, ""},
		"in a URL, encoded":  {"GET", "http://example.com/?q=" + encoded, ""},
		"in a header":        {"GET", "https://example.com/", "", "X-A", value},
		"in a header's name": {"GET", "https://example.com/", "", "X-" + value, "a"},
		"in a body":          {"POST", "https://mcp.example.com/", `{"a":"` + encoded + `"}`},
		"in a POST refused":  {"POST", "https://write.example.com/" + value, "x"},
		"my host elsewhere":  {"GET", "https://example.com/?host=home.example.com", ""},
		"in a host":          {"GET", "https://" + value + ".example.com/", ""},
		"in a long URL":      {"GET", "https://api.example.com/home.example.com/" + strings.Repeat("a", maxURL), ""},
		"on a low port":      {"GET", "http://example.com:25/" + value, ""},
		"before a wrong use": {"GET", "https://example.com/" + value, "", "Expect", "x"},
		"in a method":        {strings.ToUpper(value), "https://example.com/", ""},
		"in a path logged":   {"GET", "https://api.example.com/home.example.com", ""},
		// A host and a path, which come apart in a tunnel.
		"over a host and a path":              {"GET", "https://example.com/our-team/x", ""},
		"over a host and a path, encoded":     {"GET", "https://example.com/our%2Dteam", ""},
		"over a host and a path, plain":       {"GET", "http://example.com/our-team/x", ""},
		"over a host and a path, with a port": {"GET", "http://example.com:8080/our-team/x", ""},
		"over a host, a port and a path":      {"GET", "https://example.com:8081/this", ""},
		"over the port that goes unsaid":      {"GET", "https://example.com/that", ""},
		"over a scheme, a host and a path":    {"GET", "https://example.com/those", ""},
		"over a host and a path logged":       {"GET", "https://api.example.com/our-team", ""},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, nil)
			if status, _ := l.send("GET", "https://example.com/", ""); status != 200 { // an open connection
				t.Fatalf("before: %d", status)
			}
			l.received()
			status, body := l.send(c[0], c[1], c[2], c[3:]...)
			if status != 403 || !strings.Contains(body, "forbidden value") {
				t.Errorf("%d %s", status, body)
			}
			for _, to := range []string{"https://example.com/", "http://example.com/", "https://api.example.com/"} {
				if status, _ := l.send("GET", to, ""); status == 200 {
					t.Errorf("%s still answers", to)
				}
			}
			if got := l.received(); len(got) > 0 {
				t.Errorf("%d requests left", len(got))
			}
			select {
			case f := <-l.stops:
				if f.Line == 0 {
					t.Error("OnStop does not know which entry")
				}
			case <-time.After(5 * time.Second):
				t.Error("OnStop was not called")
			}
			out := strings.ToLower(l.log.String())
			if where, ok := strings.CutPrefix(name, "in a "); ok && slices.Contains([]string{"host", "method", "body"}, where) && !strings.Contains(out, `"where":"`+where) {
				t.Errorf("the log does not say where: %s", out)
			}
			if !strings.Contains(out, `"list_line"`) || strings.Contains(out, value) || strings.Contains(out, "/home.") || strings.Contains(out, "/our-team") || strings.Contains(body, value) {
				t.Errorf("the log: %s", out)
			}
			l.Resume()
			if status, _ := l.send("GET", "https://example.com/", ""); status != 200 {
				t.Errorf("after resume: %d", status)
			}
		})
	}
	l := newLab(t, func(c *Config) { c.Stopped = true })
	if status, _ := l.send("GET", "http://example.com/not-looked-at", ""); status != 403 || strings.Contains(l.log.String(), "example.com") {
		t.Errorf("a proxy started closed answers %d", status)
	}
}

// raw opens a connection to the proxy and sends bytes as they are. It gives the answer's status, 0 when there is none.
func (l *lab) raw(text string) (net.Conn, int) {
	l.t.Helper()
	c, err := net.Dial("tcp", l.addr)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { shut(c) })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	auth := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("sandbox:"+password)) + "\r\n"
	if _, err := io.WriteString(c, strings.ReplaceAll(text, "AUTH\r\n", auth)); err != nil {
		l.t.Fatal(err)
	}
	answer, err := http.ReadResponse(bufio.NewReader(c), nil) //nolint:bodyclose // the connection goes on, closed above
	if err != nil {
		return c, 0
	}
	if answer.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(answer.Body)
		l.refusal = string(text)
	}
	return c, answer.StatusCode
}

func TestOnlyItsSandbox(t *testing.T) {
	l := newLab(t, nil)
	l.client = l.clientOf("another", true)
	for _, to := range []string{"http://example.com/", "https://example.com/", "http://" + TestHost + "/"} {
		if status, body := l.send("GET", to, ""); status != 407 && !strings.Contains(body, "Proxy Authentication Required") {
			t.Errorf("%s: %d %s", to, status, body)
		}
	}
	for _, text := range []string{"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"} {
		if _, answer := l.raw(text); answer != 407 {
			t.Errorf("without a password: %v", answer)
		}
	}
	if out := l.log.String(); strings.Count(out, "no password") != 1 { // the others are counted: TestRepeated
		t.Errorf("the log misses the first try, or has a line for each: %s", out)
	}
	if _, answer := l.raw("GET / HTTP/1.1\r\nHost: example.com\r\nAUTH\r\n\r\n"); answer != 400 {
		t.Errorf("not a proxy's request: %v", answer)
	}
	if got := l.received(); len(got) > 0 {
		t.Errorf("%d requests left", len(got))
	}
}

func TestTunnelKeepsItsHost(t *testing.T) {
	l := newLab(t, nil)
	open := func(name string) (*tls.Conn, error) {
		c, answer := l.raw("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nAUTH\r\n\r\n")
		if answer != 200 {
			t.Fatalf("no tunnel: %v", answer)
		}
		s := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: name != "example.com", NextProtos: []string{"http/1.1"}}) //nolint:gosec // the refusal is the proxy's
		if name == "example.com" {
			s = tls.Client(c, &tls.Config{ServerName: name, RootCAs: l.roots, NextProtos: []string{"http/1.1"}})
		}
		return s, s.Handshake()
	}
	for _, name := range []string{"api.example.com", ""} {
		if _, err := open(name); err == nil {
			t.Errorf("the TLS name %q is accepted in a tunnel to example.com", name)
		}
	}
	for request, want := range map[string]int{
		"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n":                                                             200,
		"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n":                                                         421,
		"GET https://api.example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n":                                      421,
		"GET / HTTP/1.1\r\nHost: example.com:8443\r\n\r\n":                                                        421,
		"GET / HTTP/1.1\r\nHost: example.com\r\nHost: api.example.com\r\n\r\n":                                    400,
		"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n":                               421,
		"GET / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n":                      403,
		"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n": 403,
	} {
		s, err := open("example.com")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(s, request); err != nil {
			t.Fatal(err)
		}
		answer, err := http.ReadResponse(bufio.NewReader(s), nil) //nolint:bodyclose // the connection is closed by raw
		if err != nil || answer.StatusCode != want {
			t.Errorf("%q: %v, %v", request, answer, err)
		}
	}
}

// The path that a rule judges is the one that leaves.
func TestPathAsSent(t *testing.T) {
	l := newLab(t, nil)
	for _, target := range []string{"x:http://other.example/admin", "x:*", "*"} {
		c, _ := l.raw("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nAUTH\r\n\r\n")
		s := tls.Client(c, &tls.Config{ServerName: "api.example.com", RootCAs: l.roots, NextProtos: []string{"http/1.1"}})
		if _, err := io.WriteString(s, "GET "+target+" HTTP/1.1\r\nHost: api.example.com\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		answer, err := http.ReadResponse(bufio.NewReader(s), nil) //nolint:bodyclose // the connection is closed by raw
		if err != nil || answer.StatusCode == 200 {
			t.Errorf("%s: %v, %v", target, answer, err)
		}
	}
	git := []string{"Content-Type", "application/x-git-upload-pack-request"}
	if status, _ := l.send("POST", "https://write.example.com/api/files/x%2Fgit-upload-pack", "x", git...); status != 403 {
		t.Errorf("a path that only looks like git's once decoded: %d", status)
	}
	if got := l.received(); len(got) > 0 {
		t.Errorf("left: %s", got[0].RequestURI)
	}
}

func TestLoginStaysSafe(t *testing.T) {
	l := newLab(t, nil)
	for _, to := range []string{"http://api.example.com/", "https://api.example.com:8443/", "http://api.example.com:443/", "http://model.example.com/"} {
		if status, _ := l.send("GET", to, ""); status != 403 {
			t.Errorf("%s: %d", to, status)
		}
	}
	if got := l.received(); len(got) > 0 {
		t.Errorf("the login left in clear, or to another port: %v", got[0].Header)
	}
	l.client = l.clientOf(password, false)
	if status, _ := l.send("GET", "https://api.example.com/", "", "Connection", "Authorization, X-A", "X-A", "1"); status != 200 {
		t.Fatalf("%d", status)
	}
	if got := l.received(); len(got) != 1 || got[0].Header.Get("Authorization") != "Bearer sandbox" || got[0].Header.Get("X-A") != "" {
		t.Errorf("the client removed the sandbox's login: %v", got)
	}
}

func TestFailuresSayLittle(t *testing.T) {
	l := newLab(t, nil)
	l.connect = func(context.Context, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("read tcp my-address->theirs: reset, for " + value)
	}
	for _, to := range []string{"https://example.com/", "https://nowhere.example.com/"} {
		if status, body := l.send("GET", to, ""); status != 502 || strings.Contains(body, "my-address") || strings.Contains(body, "not found\n") {
			t.Errorf("%s: %d %s", to, status, body)
		}
	}
	if status, body := l.send("GET", "http://127.0.0.1/", ""); status != 502 || !strings.Contains(body, "my machine") {
		t.Errorf("a refusal does not say why: %d %s", status, body)
	}
	if out := l.log.String(); strings.Count(out, `"msg":"failed"`) != 3 || strings.Contains(out, value) || strings.Contains(out, "passed") {
		t.Errorf("the log: %s", out)
	}
}

func TestBodiesAreBounded(t *testing.T) {
	l := newLab(t, nil)
	// Refused by its path: before the body has come.
	if _, status := l.raw("POST http://write.example.com/x HTTP/1.1\r\nHost: write.example.com\r\nAUTH\r\nContent-Length: 9000\r\n\r\n"); status != 403 {
		t.Errorf("the proxy waits for the body of a request it refuses: %d", status)
	}
	for range 20 { // the memory comes back, more than there is
		if status, _ := l.send("POST", "https://mcp.example.com/", strings.Repeat("a", 9000)); status != 200 {
			t.Fatalf("%d", status)
		}
	}
	for range 100 {
		if l.held.mu.Lock(); l.held.left == 4*l.MaxBody {
			l.held.mu.Unlock()
			break
		}
		l.held.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if l.held.left != 4*l.MaxBody {
		t.Errorf("%d bytes left of %d", l.held.left, 4*l.MaxBody)
	}
	b := &budget{left: 10, freed: make(chan struct{})}
	if err := b.take(t.Context(), 8); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.take(ended, 3); err == nil {
		t.Error("more is taken than there is")
	}
	go b.give(8)
	if err := b.take(t.Context(), 10); err != nil {
		t.Error(err)
	}
}

// The uploads that wait for memory leave room, in the connection they share, to those that have it.
func TestParallelUploads(t *testing.T) {
	const size, uploads = 1 << 20, 12
	l := newLab(t, func(c *Config) { c.MaxBody = size })
	if status, _ := l.send("GET", "https://mcp.example.com/", ""); status != 200 { // opens the connection
		t.Fatalf("%d", status)
	}
	body := strings.Repeat("some words, ", size/12)
	var all sync.WaitGroup
	for range uploads {
		all.Go(func() {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://mcp.example.com/", io.MultiReader(strings.NewReader(body))) // of no known length
			if err != nil {
				t.Error(err)
				return
			}
			answer, err := l.client.Do(r)
			if err != nil {
				t.Error(err)
				return
			}
			_ = answer.Body.Close()
			if answer.StatusCode != 200 || answer.ProtoMajor != 2 {
				t.Errorf("%d over %s", answer.StatusCode, answer.Proto)
			}
		})
	}
	all.Wait()
}

func TestAnswerHeadersAreBounded(t *testing.T) {
	l := newLab(t, nil)
	for _, to := range []string{"http://example.com/headers", "https://example.com/headers"} { // HTTP/1.1 and HTTP/2
		if status, body := l.send("GET", to+"?300", ""); status != 200 {
			t.Errorf("%s, 300 headers: %d %s", to, status, body)
		}
		if status, body := l.send("GET", to+"?1000", ""); status != 502 || !strings.Contains(body, "too many headers") {
			t.Errorf("%s, 1000 headers: %d %s", to, status, body)
		}
	}
}

func TestConnectionsAreBounded(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close() //nolint:errcheck // the end
	l := &limited{Listener: inner, slots: make(chan struct{}, 1), done: make(chan struct{})}
	accepted := make(chan net.Conn, 2)
	go func() {
		for range 2 {
			if c, err := l.Accept(); err == nil {
				accepted <- c
			}
		}
	}()
	for range 2 {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer shut(c)
	}
	first := <-accepted
	select {
	case <-accepted:
		t.Error("a second connection is taken")
	case <-time.After(50 * time.Millisecond):
	}
	shut(first)
	shut(first)
	shut(<-accepted)
}

func TestClosedStaysClosed(t *testing.T) {
	l := newLab(t, nil)
	_ = l.Close()
	l.Resume()
	if l.Stopped() || !l.Closed() {
		t.Error("a proxy that is closed says that a forbidden value stopped it")
	}
	if _, _, err := l.begin(t.Context()); !errors.Is(err, errStopped) {
		t.Error("Resume opens a closed proxy")
	}
}

func TestStream(t *testing.T) {
	l := newLab(t, nil)
	r, _ := http.NewRequestWithContext(t.Context(), "GET", "https://example.com/stream", nil)
	answer, err := l.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close() //nolint:errcheck // only read
	// The server waits after its first event: it only comes if nothing holds it.
	b := make([]byte, 100)
	n, err := answer.Body.Read(b)
	if err != nil || string(b[:n]) != "data: 0\n\n" {
		t.Fatalf("%q, %v", b[:n], err)
	}
	if status, _ := l.send("GET", "https://example.com/?q="+value, ""); status != 403 {
		t.Fatalf("not stopped: %d", status)
	}
	if rest, err := io.ReadAll(answer.Body); err == nil {
		t.Errorf("the stream goes on after a stop: %q", rest)
	}
}

func TestSelfTest(t *testing.T) {
	l := newLab(t, nil)
	if status, _ := l.send("GET", "https://"+TestHost+"/", "", "X-Self-Test", ""); status != 403 || l.Tested() {
		t.Errorf("answered before it is expected: %d", status)
	}
	l.ExpectTest("made-for-this-test")
	if status, _ := l.send("GET", "https://"+TestHost+"/", "", "X-Self-Test", "another"); status != 403 || l.Tested() {
		t.Errorf("another value is accepted: %d", status)
	}
	if status, _ := l.send("GET", "https://"+TestHost+"/", "", "X-Self-Test", "made-for-this-test"); status != 204 || !l.Tested() {
		t.Errorf("%d, %v", status, l.Tested())
	}
	if got := l.received(); len(got) > 0 {
		t.Error("the self-test left")
	}
}

func TestOpen(t *testing.T) {
	l := newLab(t, func(c *Config) { c.Open = true })
	l.connect = func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
		if to.Addr() != public || to.Port() != 22 && to.Port() != 80 {
			return nil, errors.New("the test reached for another address")
		}
		a, b := net.Pipe()
		go func() {
			line, _ := bufio.NewReader(b).ReadString('\n')
			if to.Port() == 80 {
				_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				return
			}
			_, _ = io.WriteString(b, "echo "+line)
		}()
		return a, nil
	}
	c, answer := l.raw("CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\nAUTH\r\n\r\n")
	if answer != 200 {
		t.Fatalf("no tunnel: %v", answer)
	}
	if _, err := io.WriteString(c, "SSH "+value+"\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(c).ReadString('\n'); line != "echo SSH "+value+"\n" {
		t.Errorf("%q, %v", line, err)
	}
	if status, body := l.send("POST", "http://example.com/", "x"); status != 200 {
		t.Errorf("a POST: %d %s", status, body)
	}
	for _, host := range []string{"127.0.0.1:22", "inside.example.com:22", "[::1]:445", "router:80"} {
		if _, answer := l.raw("CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\nAUTH\r\n\r\n"); answer == 200 {
			t.Errorf("%s: %v", host, answer)
		}
	}
	// The hosts with a rule keep it.
	if status, _ := l.send("DELETE", "http://write.example.com/", ""); status != 403 {
		t.Errorf("a write host: %d", status)
	}
	if _, status := l.raw("CONNECT example.com:23 HTTP/1.1\r\nHost: a\r\nAUTH\r\n\r\n"); status != 502 || l.refusal == "" || strings.Contains(l.refusal, "the test") {
		t.Errorf("a failed connection says too much: %d %s", status, l.refusal)
	}
	if _, status := l.raw("CONNECT " + value + ".example.com:22 HTTP/1.1\r\nHost: a\r\nAUTH\r\n\r\n"); status != 502 {
		t.Errorf("a name with no server: %d", status)
	}
	if out := l.log.String(); strings.Contains(out, value) || !strings.Contains(out, `"method":"CONNECT","status":200`) {
		t.Errorf("the log: %s", out)
	}
	idle, _ := l.raw("CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\nAUTH\r\n\r\n")
	if status, _ := l.send("GET", "https://api.example.com/?q=home.example.com", ""); status != 403 {
		t.Errorf("a value on a host with a rule: %d", status)
	}
	if b, err := io.ReadAll(idle); err != nil && !errors.Is(err, net.ErrClosed) && strings.Contains(err.Error(), "timeout") {
		t.Errorf("a tunnel outlives a stop: %q, %v", b, err)
	}
}

func TestServerCertificate(t *testing.T) {
	l := newLab(t, nil)
	l.trust(x509.NewCertPool())
	if status, body := l.send("GET", "https://example.com/", ""); status != 502 {
		t.Errorf("a server nobody vouches for: %d %s", status, body)
	}
}

func TestAuthority(t *testing.T) {
	cert, key, err := NewAuthority("dev")
	if err != nil {
		t.Fatal(err)
	}
	if len(key) > 2560 {
		t.Errorf("a key of %d bytes is too large for Windows' credential store", len(key))
	}
	a, err := LoadAuthority(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	for _, host := range []string{"example.com", public.String(), public6.String()} {
		c, err := a.certificate(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
			t.Errorf("%s: %v", host, err)
		}
		if again, _ := a.certificate(host); again != c {
			t.Errorf("%s: made twice", host)
		}
	}
	other, _, _ := NewAuthority("other")
	for _, pair := range [][2][]byte{{other, key}, {cert, nil}, {nil, key}} {
		if _, err := LoadAuthority(pair[0], pair[1]); err == nil {
			t.Error("a broken authority is accepted")
		}
	}
}

// What a sandbox sends after a stop is never compared with the values, nor told apart: it could test its guesses.
func TestAfterStop(t *testing.T) {
	l := newLab(t, nil)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for range 200 {
		if _, err := l.turn(ended); err == nil {
			t.Fatal("something is checked after a stop")
		}
	}
	var waiting []net.Conn
	for range 3 {
		c, err := net.Dial("tcp", l.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer shut(c)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(c, "POST http://mcp.example.com/ HTTP/1.1\r\nHost: mcp.example.com\r\nProxy-Authorization: Basic %s\r\nContent-Length: %d\r\n\r\n",
			base64.StdEncoding.EncodeToString([]byte("sandbox:"+password)), len(value)); err != nil {
			t.Fatal(err)
		}
		waiting = append(waiting, c)
	}
	left := func() int64 {
		l.held.mu.Lock()
		defer l.held.mu.Unlock()
		return l.held.left
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for range 500 {
			if ok() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("%s: never", what)
	}
	until("the bodies are waited for", func() bool { return left() == 4*l.MaxBody-3*int64(len(value)) })
	if status, _ := l.send("GET", "https://example.com/?q="+value, ""); status != 403 {
		t.Fatalf("not stopped: %d", status)
	}
	until("a stop frees the bodies still on their way", func() bool { return left() == 4*l.MaxBody })
	var answers []string
	for i, c := range waiting {
		_, _ = io.WriteString(c, []string{value, "zone-of-guess", "zone-of-other"}[i])
		answer, err := http.ReadResponse(bufio.NewReader(c), nil) //nolint:bodyclose // the connection is closed above
		if err != nil {
			t.Fatal(err)
		}
		text, _ := io.ReadAll(answer.Body)
		answers = append(answers, fmt.Sprint(answer.StatusCode, string(text)))
	}
	if answers[0] != answers[1] || answers[1] != answers[2] || !strings.HasPrefix(answers[0], "403") || !strings.Contains(answers[0], errStopped.Error()) {
		t.Errorf("a right guess is told apart: %q", answers)
	}
	if n := strings.Count(l.log.String(), "list_line"); n != 1 {
		t.Errorf("%d requests were compared with the values", n)
	}
}

func TestCloseWhenFull(t *testing.T) {
	l := newLab(t, nil)
	for range maxConns {
		c, err := net.Dial("tcp", l.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer shut(c)
	}
	time.Sleep(100 * time.Millisecond) // until Accept waits for a place
	done := make(chan struct{})
	go func() { _ = l.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("a sandbox that holds every connection keeps the proxy from closing")
	}
}

func TestWorkIsBounded(t *testing.T) {
	l := newLab(t, nil)
	var ends []context.CancelFunc
	for range maxFlying {
		_, end, err := l.begin(t.Context())
		if err != nil {
			t.Fatal("refused below the limit")
		}
		ends = append(ends, end)
	}
	soon, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := l.begin(soon); !errors.Is(err, errStopped) {
		t.Errorf("no limit: %v", err)
	}
	if len(l.queue) != 0 {
		t.Error("one that left still waits")
	}
	for _, end := range ends {
		end()
		end() // twice is once
	}
	if len(l.flying) != 0 {
		t.Errorf("%d places are lost", len(l.flying))
	}
	if status, _ := l.send("GET", "https://example.com/", ""); status != 200 {
		t.Errorf("%d", status)
	}
	// Only so many wait: what each has sent is in memory.
	if status, _ := l.send("GET", "https://mcp.example.com/", ""); status != 200 { // opens a tunnel
		t.Errorf("%d", status)
	}
	for range maxFlying {
		_, end, err := l.begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer end()
	}
	left, leave := context.WithCancel(t.Context())
	var waiting sync.WaitGroup
	for range maxQueue {
		waiting.Go(func() { _, _, _ = l.begin(left) })
	}
	for len(l.queue) < maxQueue {
		time.Sleep(time.Millisecond)
	}
	for _, to := range []string{"https://mcp.example.com/", "http://example.com/"} {
		if status, body := l.send("GET", to, ""); status != 503 || !strings.Contains(body, errBusy.Error()) {
			t.Errorf("one more waits: %d %s", status, body)
		}
	}
	if _, status := l.raw("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nAUTH\r\n\r\n"); status != 503 {
		t.Errorf("one more tunnel waits: %d", status)
	}
	if !strings.Contains(l.log.String(), "too many requests") {
		t.Error("the log does not say so")
	}
	leave()
	waiting.Wait()
}

func TestSmallThings(t *testing.T) {
	l := newLab(t, nil)
	if _, status := l.raw("GET http://example.com HTTP/1.1\r\nHost: example.com\r\nAUTH\r\n\r\n"); status != 200 {
		t.Errorf("a URL with no path: %d", status)
	}
	if got := l.received(); len(got) != 1 || got[0].RequestURI != "/" {
		t.Errorf("sent as %v", got)
	}
	for _, port := range []string{"22", "25"} {
		if status, _ := l.send("POST", "http://mcp.example.com:"+port+"/", "x"); status != 403 {
			t.Errorf("port %s of a write host: %d", port, status)
		}
	}
	// Refused before a body that never comes.
	if _, status := l.raw("POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\n\r\n"); status != 407 {
		t.Errorf("no password: %d", status)
	}
	l.stop(&values.Found{Line: 1})
	if _, status := l.raw("POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nAUTH\r\nContent-Length: 9\r\n\r\n"); status != 403 {
		t.Errorf("stopped: %d", status)
	}
}

// A request that a stop overtakes on its way to the server gets the same answer as the others.
func TestStopOvertakes(t *testing.T) {
	l := newLab(t, nil)
	l.connect = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		l.stop(&values.Found{Line: 1})
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if status, body := l.send("GET", "https://example.com/", ""); status != 403 || !strings.Contains(body, errStopped.Error()) {
		t.Errorf("%d %s", status, body)
	}
}

// An address that does not answer does not hold up the next one, and no connection is left open.
func TestSilentAddress(t *testing.T) {
	silent, refusing, late, hanging := v4(203, 0, 114, 1), v4(203, 0, 114, 2), v4(203, 0, 114, 3), v4(203, 0, 114, 4)
	names := fake{"slow.example.com.": {silent, silent, refusing, public}, "none.example.com.": slices.Repeat([]netip.Addr{refusing}, 10), "late.example.com.": {late, public}, "never.example.com.": slices.Repeat([]netip.Addr{silent}, 200), "example.com.": {public}, "many.example.com.": slices.Repeat([]netip.Addr{hanging}, 3*maxDials)}
	synctest.Test(t, func(t *testing.T) { silentAddress(t, names, silent, refusing, late, hanging) }) // its clock does not wait
}

func silentAddress(t *testing.T, names Resolver, silent, refusing, late, hanging netip.Addr) {
	p := &Proxy{Config: Config{Side: func() Side { return side }, Resolver: names}, out: make(chan struct{}, maxOut)}
	p.running, p.cut = context.WithCancel(t.Context())
	var open, most atomic.Int64
	closed := make(chan struct{})
	p.connect = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		switch to.Addr() {
		case silent:
			<-ctx.Done()
			return nil, ctx.Err()
		case refusing:
			return nil, errors.New("refused")
		case hanging: // it refuses after a while, longer than all the tries take to start
			now := open.Add(1) // one at a time: each starts at its own moment
			most.Store(max(most.Load(), now))
			defer open.Add(-1)
			time.Sleep(maxDials * nextDial * 5 / 4)
			return nil, errors.New("refused")
		case late: // it answers once another one was kept
			<-ctx.Done()
			near, far := net.Pipe()
			go func() {
				_, _ = far.Read(make([]byte, 1))
				close(closed)
			}()
			return near, nil
		}
		near, _ := net.Pipe()
		return near, nil
	}
	start := time.Now()
	c, err := p.dialHost(t.Context(), "slow.example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.out) != 1 {
		t.Errorf("an open connection takes %d places", len(p.out))
	}
	_ = c.Close()
	_ = c.Close()                                      // twice is once
	if took := time.Since(start); took != 2*nextDial { // the refused one adds no wait
		t.Errorf("connected after %s", took)
	}
	start = time.Now()
	if _, err := p.dialHost(t.Context(), "none.example.com", 443); err == nil || strings.Count(err.Error(), "refused") != 10 {
		t.Errorf("no address answers: %v", err)
	}
	if took := time.Since(start); took != 0 { // each refusal starts the next one
		t.Errorf("ten refusals took %s", took)
	}
	if c, err = p.dialHost(t.Context(), "late.example.com", 443); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	<-closed // the connection that came late
	if _, err := p.dialHost(t.Context(), "many.example.com", 443); err == nil || strings.Count(err.Error(), "refused") != 3*maxDials {
		t.Errorf("many addresses: %v", err)
	}
	if most.Load() != maxDials {
		t.Errorf("%d addresses tried at one time", most.Load())
	}
	// Go's client does not end what it started for a request that left: the proxy does, after a time or on a stop.
	start = time.Now()
	if _, err := p.dial(t.Context(), "tcp", "never.example.com:443"); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != dialTime {
		t.Errorf("no answer at all: %v after %s", err, time.Since(start))
	}
	for range maxOut {
		go func() { _, _ = p.dial(t.Context(), "tcp", "never.example.com:443") }()
	}
	time.Sleep(time.Second)
	start = time.Now()
	if c, err = p.dial(t.Context(), "tcp", "example.com:443"); err != nil || time.Since(start) != dialTime-time.Second {
		t.Fatalf("one more host than there are places: %v after %s", err, time.Since(start))
	}
	_ = c.(*slot).CloseWrite() // it has no half to close
	synctest.Wait()
	if len(p.out) != 0 {
		t.Errorf("%d places are lost", len(p.out))
	}
	go func() {
		time.Sleep(time.Second)
		p.stop(&values.Found{Line: 1})
	}()
	start = time.Now()
	if _, err := p.dial(t.Context(), "tcp", "never.example.com:443"); !errors.Is(err, context.Canceled) || time.Since(start) != time.Second {
		t.Errorf("a stop: %v after %s", err, time.Since(start))
	}
	p.Resume()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := p.dialHost(ctx, "slow.example.com", 443); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a stop: %v", err)
	}
}

// pair gives both ends of a connection.
func pair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // one connection is enough
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shut(a); shut(b) })
	return a, b
}

func TestHalfDone(t *testing.T) {
	client, near := pair(t)
	far, server := pair(t)
	const wait = 300 * time.Millisecond
	ended := make(chan struct{})
	go func() { pass(t.Context(), near, far, wait); close(ended) }()
	_ = client.(*net.TCPConn).CloseWrite()
	go func() { // slower in all than wait, never silent for that long
		for range 6 {
			_, _ = server.Write([]byte("x"))
			time.Sleep(wait / 3)
		}
	}()
	if b, _ := io.ReadAll(client); string(b) != "xxxxxx" {
		t.Errorf("a download is cut: %q", b)
	}
	select {
	case <-ended: // the server went silent, and never closed
	case <-time.After(5 * time.Second):
		t.Error("a silent server holds the tunnel")
	}
	client, near = pair(t)
	far, _ = pair(t)
	ended = make(chan struct{})
	go func() { pass(t.Context(), near, far, wait); close(ended) }()
	shut(client)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("a server that never said a word holds the tunnel")
	}
}

// A client can repeat a header: what a rule judged is not all that the server would read.
func TestRepeatedHeaders(t *testing.T) {
	l := newLab(t, nil)
	l.client = l.clientOf(password, false)
	const git = "application/x-git-upload-pack-request"
	for name, c := range map[string]struct {
		method, to, body string
		header           string
		values           []string
		status           int
	}{
		"one type":         {"POST", "https://write.example.com/a/git-upload-pack", "0032want", "Content-Type", []string{git}, 200},
		"two types":        {"POST", "https://write.example.com/a/git-upload-pack", "{}", "Content-Type", []string{git, "application/json"}, 403},
		"types in one":     {"POST", "https://write.example.com/a/git-upload-pack", "{}", "Content-Type", []string{git + ", application/json"}, 403},
		"an empty Expect":  {"GET", "http://example.com/", "", "Expect", []string{"", "100-continue"}, 403},
		"an empty Upgrade": {"GET", "http://example.com/", "", "Upgrade", []string{"", "websocket"}, 403},
	} {
		r, err := http.NewRequestWithContext(t.Context(), c.method, c.to, strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header[c.header] = c.values
		answer, err := l.client.Do(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = answer.Body.Close()
		if got := l.received(); answer.StatusCode != c.status || (len(got) == 1) != (c.status == 200) {
			t.Errorf("%s: %d, %d received", name, answer.StatusCode, len(got))
		}
	}
}

// The log gives the size of what left, also when the client did not.
func TestSizesInLog(t *testing.T) {
	l := newLab(t, func(c *Config) { c.Open = true })
	const size = 50_000
	for _, to := range []string{"https://model.example.com/", "http://example.com/"} {
		for _, http2 := range []bool{false, true} {
			l.client = l.clientOf(password, http2)
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, to, io.MultiReader(strings.NewReader(strings.Repeat("a", size)))) // of no known length
			if err != nil {
				t.Fatal(err)
			}
			answer, err := l.client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, answer.Body)
			_ = answer.Body.Close()
			if answer.StatusCode != 200 {
				t.Errorf("%s: %d", to, answer.StatusCode)
			}
		}
	}
	c, status := l.raw("CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\nAUTH\r\n\r\n")
	if status != 200 {
		t.Fatalf("no tunnel: %d", status)
	}
	sent := "POST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: 50000\r\n\r\n" + strings.Repeat("a", size)
	if _, err := io.WriteString(c, sent); err != nil {
		t.Fatal(err)
	}
	answer, _ := io.ReadAll(c)
	shut(c)
	want := fmt.Sprintf(`"method":"CONNECT","sent_bytes":%d,"received_bytes":%d,"open_ms":`, len(sent), len(answer))
	for wait := time.Now().Add(5 * time.Second); (strings.Count(l.log.String(), `"sent_bytes":50000,`) < 4 || !strings.Contains(l.log.String(), want)) && time.Now().Before(wait); {
		time.Sleep(10 * time.Millisecond) // a line is written after the answer
	}
	if out := l.log.String(); strings.Count(out, `"sent_bytes":50000,`) != 4 || !strings.Contains(out, want) || len(answer) == 0 {
		t.Errorf("no %s in the log: %s", want, out)
	}
}

// A plain HTTP connection that its server upgrades is counted like a tunnel, and ends like one.
func TestUpgraded(t *testing.T) {
	const size = 100_000
	for name, c := range map[string]struct {
		client, server func(net.Conn) // what each does once upgraded, before it goes silent
		sent, received int
		ahead          string // sent with the request
	}{
		"both ways": {
			func(c net.Conn) {
				_, _ = io.WriteString(c, strings.Repeat("a", size))
				_, _ = io.CopyN(io.Discard, c, 3)
				shut(c)
			},
			func(c net.Conn) {
				_, _ = io.CopyN(io.Discard, c, size)
				_, _ = io.WriteString(c, "end")
				_, _ = io.Copy(io.Discard, c)
				shut(c)
			}, size, 3, "",
		},
		"a server that is done": {func(net.Conn) {}, func(c net.Conn) { _, _ = io.WriteString(c, "end"); shut(c) }, 0, 3, ""},
		"a client that is done": {func(c net.Conn) { _, _ = io.WriteString(c, "end"); _ = c.(*net.TCPConn).CloseWrite() }, func(net.Conn) {}, 3, 0, ""},
		"a late answer": {
			func(c net.Conn) { _ = c.(*net.TCPConn).CloseWrite() },
			func(c net.Conn) {
				_, _ = io.Copy(io.Discard, c)
				time.Sleep(100 * time.Millisecond)
				_, _ = io.WriteString(c, "end")
				shut(c)
			}, 5, 3, "ahead",
		},
		"a client that went off": {func(c net.Conn) { shut(c) }, func(net.Conn) {}, 0, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, func(c *Config) { c.Open = true })
			l.wait = 300 * time.Millisecond
			l.connect = func(context.Context, netip.AddrPort) (net.Conn, error) {
				near, far := pair(t)
				go func() {
					if _, err := http.ReadRequest(bufio.NewReader(far)); err != nil {
						return
					}
					_, _ = io.WriteString(far, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: made-up\r\n\r\n")
					c.server(far)
				}()
				return near, nil
			}
			client, status := l.raw("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: made-up\r\nAUTH\r\n\r\n" + c.ahead)
			if status != http.StatusSwitchingProtocols {
				t.Fatalf("not upgraded: %d", status)
			}
			c.client(client)
			want := fmt.Sprintf(`"sent_bytes":%d,"status":101,"received_bytes":%d}`, c.sent, c.received)
			for wait := time.Now().Add(5 * time.Second); (!strings.Contains(l.log.String(), want) || len(l.flying) != 0 || len(l.out) != 0) && time.Now().Before(wait); {
				time.Sleep(10 * time.Millisecond) // its place is given back after the line is written
			}
			if out := l.log.String(); !strings.Contains(out, want) {
				t.Errorf("no %s in the log: %s", want, out)
			}
			if len(l.flying) != 0 || len(l.out) != 0 {
				t.Error("its place is not given back")
			}
		})
	}
	// One that nobody asked for is not left open.
	for _, answer := range []string{"Connection: Upgrade\r\nUpgrade: made-up", "Connection: Upgrade\r\nUpgrade: \u00e9", "Upgrade: made-up", "A: b"} {
		l := newLab(t, nil)
		l.connect = func(context.Context, netip.AddrPort) (net.Conn, error) {
			near, far := pair(t)
			go func() {
				_, _ = http.ReadRequest(bufio.NewReader(far))
				_, _ = io.WriteString(far, "HTTP/1.1 101 Switching Protocols\r\n"+answer+"\r\n\r\n")
			}()
			return near, nil
		}
		status, _ := l.send("GET", "http://example.com/", "")
		for wait := time.Now().Add(5 * time.Second); len(l.out) != 0 && time.Now().Before(wait); {
			time.Sleep(10 * time.Millisecond)
		}
		if status != http.StatusBadGateway || len(l.out) != 0 {
			t.Errorf("%q: %d, and %d places are lost", answer, status, len(l.out))
		}
	}
	// A stop ends it at once, also when its server is done.
	l := newLab(t, func(c *Config) { c.Open = true })
	l.connect = func(context.Context, netip.AddrPort) (net.Conn, error) {
		near, far := pair(t)
		go func() {
			_, _ = http.ReadRequest(bufio.NewReader(far))
			_, _ = io.WriteString(far, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: made-up\r\n\r\n")
			shut(far)
		}()
		return near, nil
	}
	client, status := l.raw("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: made-up\r\nAUTH\r\n\r\n")
	if _, err := io.ReadAll(client); status != http.StatusSwitchingProtocols || err != nil { // the server's end
		t.Fatalf("%d, %v", status, err)
	}
	l.stop(&values.Found{Line: 1})
	for wait := time.Now().Add(5 * time.Second); len(l.flying) > 0 && time.Now().Before(wait); {
		time.Sleep(10 * time.Millisecond)
	}
	if len(l.flying) > 0 {
		t.Error("an upgraded connection outlives a stop")
	}
}

// Once a stop has returned, everything that had begun is over: not a moment later.
func TestStopIsImmediate(t *testing.T) {
	l := newLab(t, func(c *Config) { c.OnStop = nil })
	type key struct{}
	for range 200 {
		ctx, end, _ := l.begin(context.WithValue(t.Context(), key{}, "kept"))
		below, cancel := context.WithCancel(ctx)
		l.stop(&values.Found{Line: 1})
		if ctx.Err() == nil || below.Err() == nil {
			t.Fatal("a request goes on after the stop")
		}
		if ctx.Value(key{}) != "kept" {
			t.Fatal("the values of the request are lost")
		}
		cancel()
		end()
		l.Resume()
	}
	client, leave := context.WithCancel(t.Context())
	ctx, end, _ := l.begin(client)
	defer end()
	leave()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Error("a request goes on without its client")
	}
}

func TestUnpacking(t *testing.T) {
	var l *lab
	var got error
	busy, free := make(chan bool), make(chan bool)
	l = newLab(t, func(c *Config) {
		c.Rules["api.example.com"] = &Rule{Admit: func(*http.Request) error { return nil }, Parts: func(r *http.Request) Unpack {
			switch r.URL.Path {
			case "/slow":
				return func([]byte, int64, func(string, []byte) error) error { busy <- true; <-free; return nil }
			case "/value":
				return func([]byte, int64, func(string, []byte) error) error { return errors.New("this holds " + value) }
			case "/stop":
				return func(_ []byte, _ int64, each func(string, []byte) error) error {
					l.stop(&values.Found{})
					got = each("file", []byte("a"))
					return got
				}
			}
			return nil
		}}
	})
	ended := make(chan int)
	go func() { status, _ := l.send("POST", "https://api.example.com/slow", "a"); ended <- status }()
	<-busy
	if status, _ := l.send("POST", "https://api.example.com/other", "a"); status != 200 {
		t.Errorf("a body that is not unpacked waits for one that is: %d", status)
	}
	free <- true
	if status := <-ended; status != 200 {
		t.Errorf("a body that is unpacked: %d", status)
	}
	if status, _ := l.send("POST", "https://api.example.com/value", "a"); status != 403 || strings.Contains(l.log.String(), value) || !strings.Contains(l.log.String(), hidden) {
		t.Errorf("a refusal that quotes a value: %d %s", status, l.log.String())
	}
	if status, _ := l.send("POST", "https://api.example.com/stop", "a"); status == 200 || !errors.Is(got, errStopped) {
		t.Errorf("the check goes on after a stop: %d %v", status, got)
	}
}

func TestLargestContent(t *testing.T) {
	l := newLab(t, func(c *Config) { c.MaxBody = 2 * maxWhole })
	var small bytes.Buffer
	w := gzip.NewWriter(&small)
	_, _ = w.Write(bytes.Repeat([]byte("."), maxWhole+1))
	_ = w.Close()
	if status, _ := l.send("POST", "https://mcp.example.com/mcp", strings.Repeat(".", maxWhole+1)); status != 403 {
		t.Errorf("a body that takes too much memory to check: %d", status)
	}
	if status, _ := l.send("POST", "https://mcp.example.com/mcp", small.String(), "Content-Encoding", "gzip"); status != 403 {
		t.Errorf("the same, compressed: %d", status)
	}
}
