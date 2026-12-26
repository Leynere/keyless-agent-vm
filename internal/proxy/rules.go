package proxy

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
)

const (
	maxURL     = 4 << 10 // bytes: signed download links take 1 to 2 KB
	maxHeaders = 8 << 10 // bytes of names and values: a registry's token takes 2 to 3 KB
)

// Rule is what the proxy does with the requests for one host. A host without a rule can only be read.
type Rule struct {
	// Admit refuses a request, or makes it one that the sandbox may send: on a host that takes a login, it removes every one
	// the request carries and adds the sandbox's own.
	Admit func(*http.Request) error
	// Body refuses a write for what its body asks, or says it in a few words for the log. It gets the body decompressed, or
	// nothing where there is none, once the forbidden values were looked for: no setting lets through a body it cannot read.
	// It can put another body in the request, such as one with the login that the sandbox only names.
	Body func(r *http.Request, body []byte) (asks string, err error)
	// Parts is for a request whose body is in another format than text, and nil for any other request. What it gives back
	// unpacks the body up to a limit, and hands over each content to look for the forbidden values in. One body is unpacked
	// at a time.
	Parts func(r *http.Request) Unpack
	// Answer changes an answer before the sandbox gets it, or blocks it: the sandbox reads the error, which tells nothing of
	// my side. It finds in the answer's request the context that Admit and Body left there.
	Answer func(*http.Response) error
	// Ended is told that a request that Admit saw is over, whatever its end. A rule that gives a request a context of its own,
	// so that it goes on when the sandbox leaves, learns it here.
	Ended func(*http.Request)
	// Refusal says why a request is refused in the way that its client shows, or gives no status for a page of text. The body
	// is the one that was held, if any.
	Refusal func(r *http.Request, body []byte, why string) (status int, kind string, answer []byte)
	// Services are the names a forbidden value can have next to it in the list, for which it is not looked for here. None for
	// a service where something can become public.
	Services []string
	// Unchecked is for an agent's provider: its requests hold the conversation, and so all that the agent read. The forbidden
	// values are not looked for in them. Without a Body, they pass as they come; with one, it is what judges them.
	Unchecked bool
	// Plain lets the rule serve plain HTTP and other ports than 443 too: only where no login is added.
	Plain bool
	// LogPath writes the path of each request in the log: only where no login is in the URL.
	LogPath bool
}

// Unpack hands over each content of a body, and stops at the first error of each.
type Unpack func(body []byte, limit int64, each func(what string, content []byte) error) error

// AdmitRead is the rule of the internet at large: read, and nothing that could make of a read a two-way channel.
func AdmitRead(r *http.Request) error {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return errors.New("only GET and HEAD pass here: this host is not one this sandbox can write to (network.write)")
	}
	if r.ContentLength != 0 {
		return errors.New("a read has no body")
	}
	return nil
}

// admitted are the headers that pass on a host of network.write: git's, and none that can hold a login.
var admitted = []string{
	"Accept", "Accept-Encoding", "Accept-Language", "Cache-Control", "Content-Encoding", "Content-Length", "Content-Type", "Git-Protocol",
	"If-Modified-Since", "If-None-Match", "If-Range", "Pragma", "Range", "User-Agent",
}

// mcp are the ones of the Model Context Protocol, for an entry with any: true. The last two and DELETE are for servers on
// the revisions of 2025, which keep sessions.
var mcp = []string{"Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Mcp-Session-Id", "Last-Event-Id"}

// KeepHeaders drops the headers that are neither git's nor kept: every login that the sandbox sends is in one of them.
func KeepHeaders(r *http.Request, keep func(name string) bool) {
	for name := range r.Header {
		if !slices.Contains(admitted, name) && !keep(name) {
			r.Header.Del(name)
		}
	}
}

// WriteHost is the rule of a host of network.write. Without open (any: true), only git's fetch writes there: the proxy
// does not know every way the host takes a login, so nothing can be sent to somebody else's account on it.
func WriteHost(host string, open bool) *Rule {
	return &Rule{Services: []string{host}, Plain: true, Admit: func(r *http.Request) error {
		KeepHeaders(r, func(name string) bool {
			return open && (slices.Contains(mcp, name) || strings.HasPrefix(name, "Mcp-Param-"))
		})
		switch {
		case r.Method != http.MethodPost && (r.Method != http.MethodDelete || !open):
			return AdmitRead(r)
		case open:
			return nil
		}
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "application/x-git-upload-pack-request" || !strings.HasSuffix(r.URL.EscapedPath(), "/git-upload-pack") || r.URL.RawQuery != "" {
			return errors.New("only git's fetch writes to this host: its entry in network.write does not say any: true")
		}
		return nil
	}}
}

// check refuses what no rule lets through, on any host.
func check(r *http.Request) error {
	size := 0
	for name, values := range r.Header {
		for _, v := range values {
			size += len(name) + len(v)
		}
	}
	writes := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch
	switch {
	case r.Method == http.MethodConnect, len(r.Header["Upgrade"]) > 0, tokens(r.Header["Connection"], "upgrade"):
		return errors.New("a connection cannot become another one here, such as a WebSocket")
	case !writes && (len(r.TransferEncoding) > 0 || len(r.Header["Expect"]) > 0), len(r.Trailer) > 0:
		return errors.New("a chunked read, Expect and trailers are not passed on")
	case len(r.Header["Content-Type"]) > 1: // a rule reads one, and the server could take another
		return errors.New("a request has one Content-Type")
	case r.URL.Opaque != "" || !strings.HasPrefix(r.URL.Path, "/"):
		return errors.New("the request names no path of its host")
	case r.URL.User != nil:
		return errors.New("a login in the URL is not passed on")
	case len(r.RequestURI) > maxURL:
		return fmt.Errorf("the URL is over %d bytes", maxURL)
	case size > maxHeaders:
		return fmt.Errorf("the headers are over %d bytes in all", maxHeaders)
	}
	return nil
}

// dropHop removes the headers that are for this connection only: here, before a rule adds any, since a client can name in
// Connection one that the rule is about to add.
func dropHop(h http.Header) {
	for _, v := range h["Connection"] {
		for name := range strings.SplitSeq(v, ",") {
			h.Del(textproto.TrimString(name))
		}
	}
	h.Del("Connection")
}

func tokens(values []string, token string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(textproto.TrimString(part), token) {
				return true
			}
		}
	}
	return false
}
