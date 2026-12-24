package proxy

import (
	"bufio"
	"net"
	"net/http"
	"sync"
)

// tunnel is a connection opened with CONNECT, to a host that cannot change.
type tunnel struct {
	net.Conn
	host string
	port uint16
}

type tunnelKey struct{}

// hijacked is a connection taken over from the server, which may have read a little ahead.
type hijacked struct {
	net.Conn
	read *bufio.Reader
}

func (h *hijacked) Read(b []byte) (int, error) { return h.read.Read(b) }

func (h *hijacked) CloseWrite() error {
	if half, ok := h.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return h.Close()
}

// shut closes a connection at its end, when an error changes nothing.
func shut(c net.Conn) { _ = c.Close() }

// tunnels is the listener of the inner server: it gives it each tunnel as a connection.
type tunnels struct {
	ready  chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func (t *tunnels) add(c net.Conn) {
	select {
	case t.ready <- c:
	case <-t.closed:
		shut(c)
	}
}

func (t *tunnels) Accept() (net.Conn, error) {
	select {
	case c := <-t.ready:
		return c, nil
	case <-t.closed:
		return nil, net.ErrClosed
	}
}

func (t *tunnels) Close() error {
	t.once.Do(func() { close(t.closed) })
	return nil
}

func (t *tunnels) Addr() net.Addr { return &net.TCPAddr{} }

// counter remembers what an answer was, for the log.
type counter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (c *counter) WriteHeader(status int) {
	if status >= 200 {
		c.status = status
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *counter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(b)
	c.bytes += int64(n)
	return n, err
}

// Unwrap lets the server flush each piece of an answer.
func (c *counter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
