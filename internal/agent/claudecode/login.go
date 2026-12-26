// Package claudecode keeps Claude Code's login out of its sandbox, and to its own work (docs/adr/0002-agents.md). The proxy
// holds the login and remote control's secrets, the VM gets placeholders, and only the listed calls pass on Anthropic's
// hosts, for the environments and the sessions that Anthropic gave to this sandbox.
package claudecode

import (
	"bytes"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Store keeps the secrets of one sandbox out of its VM, across a restart of the proxy.
type Store interface {
	// Load gives what was saved last, or nothing.
	Load() ([]byte, error)
	// Save replaces it, whole or not at all: it can hold a login whose former one no longer works. It takes a few KB, and
	// up to some hundreds after many sessions: more than some keychains take in one entry.
	Save(secrets []byte) error
	Delete() error
}

// Login is the Claude login of one sandbox.
type Login struct {
	store  Store
	client *http.Client

	turn chan struct{} // held by the one sign-in or renewal on its way: Anthropic takes a refresh token once

	mu   sync.Mutex
	held secrets
	open *Code // of the sign-in that may pass, if any
	adds bool  // its trusted device is on its way
}

// grant is what one sign-in gave, or its last renewal.
type grant struct {
	Access  string `json:"access"`
	Refresh string `json:"refresh"`
	Client  string `json:"client"`  // the id that Claude Code gives itself, asked for at the logout
	Cut     bool   `json:"cut"`     // the answer of a renewal was not seen: Anthropic may have given another login
	Revoked bool   `json:"revoked"` // Anthropic said so of the refresh token: a renewal gives nothing anymore
	Refused bool   `json:"refused"` // a renewal was, or the sandbox logged out, so its owner has to sign in again
}

// secrets are what the store keeps. A login's old placeholders stand for the current one: Anthropic refuses the old token
// as soon as it is renewed, while calls of the sandbox still name it.
type secrets struct {
	grant
	Past         []grant  `json:"past"` // logins that another sign-in replaced, or that came too late: still to revoke
	Lost         bool     `json:"lost"` // the answer of a sign-in was not seen: Anthropic may have given a login that is not here
	AccessGiven  []string `json:"access_given"`
	RefreshGiven []string `json:"refresh_given"`
	Device       swap     `json:"device"`
	Remote       []swap   `json:"remote"` // the environments' keys and the sessions' tokens, the last used at the end
	Environments []string `json:"environments"`
	Sessions     []string `json:"sessions"` // without what comes before their _, which changes from a path to another
}

type swap struct {
	Given string `json:"given"` // the placeholder
	Real  string `json:"real"`
}

const (
	maxGiven        = 20
	maxRemote       = 100
	maxEnvironments = 10
	maxSessions     = 200
)

// New reads the login that the store has, if any. The client is for the logout.
func New(store Store, client *http.Client) (*Login, error) {
	if store == nil || client == nil {
		return nil, errors.New("the Claude login misses its store or its client")
	}
	own := *client
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if own.Timeout == 0 {
		own.Timeout = 30 * time.Second
	}
	l := &Login{store: store, client: &own, turn: make(chan struct{}, 1)}
	saved, err := store.Load()
	if err != nil {
		return nil, err
	}
	if len(saved) > 0 && json.Unmarshal(saved, &l.held) != nil { // not in the message: it can quote a secret
		return nil, errors.New("the saved Claude login cannot be read")
	}
	return l, nil
}

// OpenSignIn lets one sign-in through, with this code only and once, until CloseSignIn. With another one, an agent could sign
// the sandbox in to somebody else's account, and send there what it holds.
func (l *Login) OpenSignIn(c Code) { l.setOpen(&c) }

// CloseSignIn ends OpenSignIn.
func (l *Login) CloseSignIn() { l.setOpen(nil) }

func (l *Login) setOpen(c *Code) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open = c
}

// SignedIn says whether a login is held, that Anthropic did not refuse and that the sandbox did not log out.
func (l *Login) SignedIn() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held.Access != "" && !l.held.Refused
}

// save is called with the lock.
func (l *Login) save() error {
	b, err := json.Marshal(l.held)
	if err == nil {
		err = l.store.Save(b)
	}
	if err != nil {
		return errors.New("the login of this answer could not be saved on the owner's side: try again") // the cause can tell of my side
	}
	return nil
}

const mark = "kavmplaceholder" // in each placeholder: no secret of Anthropic's holds it

var (
	start  = regexp.MustCompile(`^sk-ant-[a-z]+\d*-`)
	signed = regexp.MustCompile(`^(sk-ant-[a-z]+\d*-)?eyJ[\w-]+\.[\w-]+\.[\w-]+$`)
	// secret finds, in a text, what looks like a secret of Anthropic's or a signed token.
	secret = regexp.MustCompile(`sk-ant-[a-z]+\d*-(eyJ[\w-]+\.[\w-]+\.[\w-]+|[\w-]{20,})|eyJ[\w-]+\.[\w-]+\.[\w-]+`)
	ours   = regexp.MustCompile(`^[\w.-]*` + mark + `-?[A-Z2-7]{26}$`)
)

// placeholder looks like the secret that it stands for. A signed token keeps its readable part, where Claude Code finds its
// expiry, and loses its signature.
func placeholder(value string) string {
	if signed.MatchString(value) {
		return value[:strings.LastIndex(value, ".")+1] + mark + rand.Text()
	}
	return start.FindString(value) + mark + "-" + rand.Text()
}

func last[T any](all []T, most int) []T { return all[max(0, len(all)-most):] }

// known puts a name at the end of a list, once.
func known(all []string, name string, most int) []string {
	return last(append(slices.DeleteFunc(all, func(one string) bool { return one == name }), name), most)
}

// give keeps a secret of remote control, and gives its placeholder.
func (l *Login) give(value string) string {
	for _, s := range l.held.Remote {
		if s.Real == value {
			l.remote(s.Given)
			return s.Given
		}
	}
	s := swap{placeholder(value), value}
	l.held.Remote = last(append(l.held.Remote, s), maxRemote)
	return s.Given
}

// remote gives the secret of remote control that a placeholder stands for, or nothing. The one used is the last to be
// forgotten: the environment's key is given once, before many sessions' tokens.
func (l *Login) remote(given string) string {
	at := slices.IndexFunc(l.held.Remote, func(s swap) bool { return s.Given == given })
	if at < 0 {
		return ""
	}
	s := l.held.Remote[at]
	l.held.Remote = append(slices.Delete(l.held.Remote, at, at+1), s)
	return s.Real
}

// opaque are the ends of the names under which an answer gives a secret, whatever it looks like.
var opaque = []string{"secret", "token", "jwt"}

func isOpaque(name string) bool {
	return slices.ContainsFunc(opaque, func(end string) bool { return strings.HasSuffix(strings.ToLower(name), end) })
}

// hide gives a text of an answer with its secrets kept here and placeholders in their place, also in JSON inside base64.
func (l *Login) hide(name, value string, depth int) (string, error) {
	if value == "" {
		return value, nil
	}
	if inner, wrap, ok := unwrap(value); ok {
		if depth == 0 {
			return "", errDeep
		}
		changed := false
		out, err := edit(inner, func(name, value string) (string, error) {
			hidden, err := l.hide(name, value, depth-1)
			changed = changed || hidden != value
			return hidden, err
		})
		switch {
		case err != nil:
			return "", err
		case changed:
			return wrap(out), nil
		case isOpaque(name): // a secret, in a form that nothing here knows
			return l.standIn(value), nil
		}
		return value, nil
	}
	if ours.MatchString(value) {
		return value, nil // given back
	}
	if strings.EqualFold(name, "device_token") {
		if l.held.Device.Real != value {
			l.held.Device = swap{placeholder(value), value}
		}
		return l.held.Device.Given, nil
	}
	if isOpaque(name) {
		return l.standIn(value), nil
	}
	return secret.ReplaceAllStringFunc(value, l.standIn), nil
}

func (l *Login) standIn(value string) string {
	switch {
	case strings.Contains(value, mark):
		return value
	case value == l.held.Access:
		return l.held.AccessGiven[len(l.held.AccessGiven)-1]
	case value == l.held.Refresh:
		return l.held.RefreshGiven[len(l.held.RefreshGiven)-1]
	}
	return l.give(value)
}

// cleanHeaders drops the headers of an answer that hold a secret, and its cookies. It is called without the lock.
func (l *Login) cleanHeaders(all http.Header) {
	l.mu.Lock()
	defer l.mu.Unlock()
	look := l.looks(false)
	for name, values := range all {
		if name == "Set-Cookie" || slices.ContainsFunc(values, func(v string) bool { return look(v) != nil }) {
			all.Del(name)
		}
	}
}

const maxDepth = 3 // of what is encoded in what is encoded

var errDeep = errors.New("this answer of Anthropic's is encoded too many times to be read")

var errLeak = errors.New("this answer of Anthropic's holds a secret where none is expected: it stays out of the sandbox")

// looks gives what refuses a text that holds a secret: one that is held, or one that looks like Anthropic's, also in JSON
// inside base64. Signed tokens count only where Anthropic gives secrets: the organization's settings come with a signature,
// which Claude Code checks.
func (l *Login) looks(gives bool) func(string) error {
	held := []string{l.held.Access, l.held.Refresh, l.held.Device.Real}
	for _, g := range l.held.Past {
		held = append(held, g.Access, g.Refresh)
	}
	for _, s := range l.held.Remote {
		held = append(held, s.Real)
	}
	var look func(s string, depth int) error
	look = func(s string, depth int) error {
		for _, one := range held {
			if len(one) >= 16 && strings.Contains(s, one) { // a shorter one is in many texts
				return errLeak
			}
		}
		for _, found := range secret.FindAllString(s, -1) {
			if !strings.Contains(found, mark) && (gives || strings.HasPrefix(found, "sk-ant-")) {
				return errLeak
			}
		}
		inner, _, ok := unwrap(s)
		switch {
		case !ok:
			return nil
		case depth == 0:
			return errDeep
		}
		if err := each(inner, func(_, value string) error { return look(value, depth-1) }); !errors.Is(err, errJSON) {
			return err
		}
		return errors.New("this answer of Anthropic's holds something encoded that cannot be read")
	}
	return func(s string) error { return look(s, maxDepth) }
}

// clean refuses an answer that still holds a secret.
func (l *Login) clean(body []byte, gives bool) error {
	look := l.looks(gives)
	if err := look(string(body)); err != nil {
		return err
	}
	if err := each(body, func(_, value string) error { return look(value) }); !errors.Is(err, errJSON) {
		return err
	}
	return nil // not JSON: read as it is
}

// keepLogin keeps the login of an answer of the sign-in or of a renewal, and gives the answer with placeholders.
func (l *Login) keepLogin(body []byte, d *doing) ([]byte, error) {
	all, err := object(body)
	if err != nil {
		return nil, errors.New("this answer to a sign-in or a renewal cannot be read")
	}
	access, refresh := text(all["access_token"]), text(all["refresh_token"])
	if access == "" {
		return nil, errors.New("this answer to a sign-in or a renewal gives no login")
	}
	if d.signIn != nil {
		l.held.Lost = d.cut // this one is here; one that was lost before it still is
		if l.open != d.signIn {
			l.held.Past = append(l.held.Past, grant{Access: access, Refresh: refresh, Client: d.client})
			return nil, errors.Join(errors.New("this login came after the sign-in was closed: the sandbox does not get it"), l.save())
		}
		if l.held.Access != "" {
			l.held.Past = append(l.held.Past, l.held.grant)
		}
		l.held.grant = grant{}
		l.held.Device = swap{} // the account may be another one
		l.open = nil
	}
	l.held.Access, l.held.Cut, l.held.Revoked, l.held.Refused = access, false, false, false
	l.held.AccessGiven = last(append(l.held.AccessGiven, placeholder(access)), maxGiven)
	if refresh != "" {
		l.held.Refresh = refresh
		l.held.RefreshGiven = last(append(l.held.RefreshGiven, placeholder(refresh)), maxGiven)
	}
	if d.client != "" {
		l.held.Client = d.client
	}
	out, err := edit(body, func(_, value string) (string, error) {
		if value == access || refresh != "" && value == refresh {
			return l.standIn(value), nil
		}
		return value, nil
	})
	if err != nil {
		return nil, err
	}
	return out, errors.Join(l.save(), l.clean(out, true))
}

var given = regexp.MustCompile(`^(env|cse|session)_\w+$`)

// keepRemote keeps what an answer gives to remote control: its secrets, the environment, the session of a work.
func (l *Login) keepRemote(body []byte, c *call, path string) ([]byte, error) {
	if string(bytes.TrimSpace(body)) == "null" { // no work yet
		return body, nil
	}
	all, err := object(body)
	if err != nil {
		return nil, fmt.Errorf("this answer of remote control cannot be read (%s, %d bytes)", kind(body), len(body))
	}
	before, err := json.Marshal(l.held)
	if err != nil {
		return nil, err
	}
	kept := false
	defer func() {
		if !kept { // the sandbox asks again: what it did not get is not held either, or it would never be saved
			var old secrets
			if json.Unmarshal(before, &old) == nil {
				l.held = old
			}
		}
	}()
	if path == bridge {
		if id := text(all["environment_id"]); given.MatchString(id) {
			l.held.Environments = known(l.held.Environments, id, maxEnvironments)
		}
	}
	for _, id := range sessionsOf(all, path) {
		if given.MatchString(id) && !strings.HasPrefix(id, "env_") {
			l.held.Sessions = known(l.held.Sessions, bare(id), maxSessions)
		}
	}
	out, err := edit(body, func(name, value string) (string, error) { return l.hide(name, value, maxDepth) })
	if err != nil {
		return nil, err
	}
	after, err := json.Marshal(l.held)
	if err != nil {
		return nil, err
	}
	if string(before) != string(after) {
		if err := l.save(); err != nil {
			return nil, err
		}
	}
	kept = true
	return out, l.clean(out, c.answer == gives)
}

// sessionsOf gives the ids of the session that an answer is about, from where F2 saw Anthropic write them. Another session that
// it speaks of, such as a parent, is not the sandbox's.
func sessionsOf(all map[string]jsontext.Value, path string) []string {
	in := func(name string) string {
		one, err := object(all[name])
		if err != nil {
			return ""
		}
		return text(one["id"])
	}
	switch {
	case path == sessions:
		return []string{in("session"), text(all["id"])}
	case strings.HasSuffix(path, "/work/poll"):
		return []string{in("data")} // the work itself has an id too
	}
	return nil
}

// bare gives a session's id without its kind: the same session is cse_x on some paths, and session_x on others.
func bare(id string) string {
	_, rest, _ := strings.Cut(id, "_")
	return rest
}
