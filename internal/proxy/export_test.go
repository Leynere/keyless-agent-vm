package proxy

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/Leynere/keyless-agent-vm/internal/values"
)

// What the tests of the rules that other packages make need of the lab: those packages import this one.

const Value = value

type Lab struct{ *lab }

// NewLab makes a proxy whose every host is at one server.
func NewLab(t *testing.T, server *httptest.Server, change func(*Config)) Lab {
	t.Helper()
	l := newLab(t, func(c *Config) {
		c.Resolver = fake{
			"github.com.": {public}, "api.github.com.": {public},
			"api.anthropic.com.": {public}, "platform.claude.com.": {public}, "mcp-proxy.anthropic.com.": {public},
		}
		change(c)
	})
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	l.trust(pool)
	l.connect = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	return Lab{l}
}

// Env is what a program in the sandbox finds the proxy with.
func (l Lab) Env() []string {
	file := filepath.Join(l.t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.Authority.cert.Raw}), 0o600); err != nil {
		l.t.Fatal(err)
	}
	at := url.URL{Scheme: "http", User: url.UserPassword("sandbox", password), Host: l.addr}
	return []string{"HTTPS_PROXY=" + at.String(), "GIT_SSL_CAINFO=" + file}
}

func (l Lab) Send(method, to, body string, headers ...string) (int, string) {
	return l.send(method, to, body, headers...)
}

func (l Lab) Client() *http.Client { return l.client }

func (l Lab) Log() string { return l.log.String() }

// Stop gives what stopped the sandbox, or nil.
func (l Lab) Stop() *values.Found {
	select {
	case f := <-l.stops:
		return f
	default:
		return nil
	}
}
