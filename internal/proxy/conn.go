package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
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

// limited is a listener with so many connections open at most: the next one waits.
type limited struct {
	net.Listener
	slots chan struct{}
	once  sync.Once
	done  chan struct{}
}

// Close also ends an Accept that waits for a place: Go's server waits for it before it closes the connections.
func (l *limited) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &slot{Conn: c, free: sync.OnceFunc(func() { <-l.slots })}, nil
}

type slot struct {
	net.Conn
	free func()
}

func (s *slot) Close() error {
	defer s.free()
	return s.Conn.Close()
}

func (s *slot) CloseWrite() error { return s.Conn.(interface{ CloseWrite() error }).CloseWrite() }

// patient is a side of a tunnel. Once the other is done, it may stay silent for wait only.
type patient struct {
	net.Conn
	half *atomic.Bool
	wait time.Duration
}

func (p *patient) Read(b []byte) (int, error) {
	if p.half.Load() {
		_ = p.SetReadDeadline(time.Now().Add(p.wait))
	}
	return p.Conn.Read(b)
}

// budget is the memory that all the bodies held at one time share.
type budget struct {
	mu    sync.Mutex
	left  int64
	freed chan struct{} // closed when some is given back
}

func (b *budget) take(ctx context.Context, n int64) error {
	for {
		b.mu.Lock()
		if b.left >= n {
			b.left -= n
			b.mu.Unlock()
			return nil
		}
		freed := b.freed
		b.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (b *budget) give(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.left += n
	close(b.freed)
	b.freed = make(chan struct{})
}

// counter remembers what an answer was, for the log.
type counter struct {
	http.ResponseWriter
	status int
	bytes  int64
	cause  error // why there was no answer: not for the sandbox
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

// meter counts the bytes of a body as they leave. The transport can still read when the request ends.
type meter struct {
	io.ReadCloser
	bytes atomic.Int64
}

func (m *meter) Read(b []byte) (int, error) {
	n, err := m.ReadCloser.Read(b)
	m.bytes.Add(int64(n))
	return n, err
}
