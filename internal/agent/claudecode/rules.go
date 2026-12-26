package claudecode

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

// Rules gives the proxy its rules for Anthropic's hosts, and for those of Claude Code's telemetry.
func (l *Login) Rules() map[string]*proxy.Rule {
	all := map[string]*proxy.Rule{
		apiHost:   {Admit: l.admitAPI, Body: l.judgeAPI, Answer: l.answerAPI, Ended: l.ended, Refusal: refusal, Unchecked: true, LogPath: true},
		tokenHost: {Admit: l.admitToken, Body: l.judgeToken, Answer: l.answerToken, Ended: l.ended, Refusal: refusal, LogPath: true},
	}
	for host, why := range closed {
		all[host] = &proxy.Rule{Admit: func(*http.Request) error { return errors.New(why) }, Refusal: refusal}
	}
	return all
}

// refusal is an error in Anthropic's form. Never 401: Claude Code would renew its login, and so again at each refusal.
func refusal(_ *http.Request, _ []byte, why string) (int, string, []byte) {
	b, err := json.Marshal(map[string]any{"type": "error", "error": map[string]string{"type": "permission_error", "message": why}}, json.Deterministic(true))
	if err != nil {
		return 0, "", nil
	}
	return http.StatusForbidden, "application/json", b
}

// doing is what a request was admitted for: its body and its answer are read as such.
type doing struct {
	*call         // on the API
	token  string // on the sign-in's host: the path, for a call that carries or gives the login
	signIn *Code  // of a sign-in
	client string
	ends   string      // the refresh token that a logout has Anthropic revoke
	cut    bool        // the answer of a renewal before this one was not seen, or for a sign-in, of a sign-in
	noted  bool        // by await, for this one
	sent   atomic.Bool // it got a connection to Anthropic, which may have received it from then on
	next   func()      // lets the next sign-in or renewal go, or the next trusted device
	end    func()
}

func (l *Login) ended(r *http.Request) {
	d, err := doingOf(r)
	if err != nil {
		return
	}
	if d.noted && !d.sent.Load() { // before the next one goes, which makes its own note
		l.forgo(d)
	}
	if d.next != nil {
		d.next()
	}
	if d.end != nil {
		d.end()
	}
}

type doingKey struct{}

func (d *doing) in(r *http.Request) {
	*r = *r.WithContext(context.WithValue(r.Context(), doingKey{}, d))
}

func doingOf(r *http.Request) (*doing, error) {
	if d, ok := r.Context().Value(doingKey{}).(*doing); ok {
		return d, nil
	}
	return nil, errors.New("this request was not admitted")
}

// strip leaves the headers that Claude Code's requests need, and no login of any form.
func strip(r *http.Request) {
	proxy.KeepHeaders(r, passes)
	for name, all := range r.Header {
		if slices.ContainsFunc(all, secret.MatchString) {
			r.Header.Del(name)
		}
	}
}

func hasBody(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}

func (l *Login) admitAPI(r *http.Request) error {
	path := r.URL.EscapedPath()
	c, environmentID, sessionID := find(r.Method, path)
	if c == nil {
		return errors.New(about(path))
	}
	if !hasBody(r.Method) && r.ContentLength != 0 {
		return errors.New("this call has no body")
	}
	asked, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	token, device := strings.TrimSpace(token), r.Header.Get("X-Trusted-Device-Token")
	strip(r)
	if c.answer != streams {
		r.Header.Set("Accept-Encoding", "identity") // or its answer could not be read
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case environmentID != "" && !slices.Contains(l.held.Environments, environmentID):
		return errEnvironment
	case sessionID != "" && !slices.Contains(l.held.Sessions, bare(sessionID)):
		return errSession
	case r.URL.Path == devices && (l.held.Device.Real != "" || l.adds):
		return errors.New("this sandbox has its trusted device already")
	}
	query, err := url.QueryUnescape(r.URL.RawQuery)
	if err != nil {
		return errors.New("the query of this call cannot be read")
	}
	rest := []string{query} // the path and the body are not the only places for an id
	for _, all := range r.Header {
		rest = append(rest, all...)
	}
	for _, one := range id.FindAllString(strings.Join(rest, "\n"), -1) {
		if err := l.owns(one); err != nil {
			return err
		}
	}
	login := l.remote(token)
	switch {
	case c.secret != account:
		if login == "" {
			return errors.New("this call takes a secret of remote control that this sandbox was not given: start remote control again")
		}
	case login != "" && environmentID != "": // Claude Code sends the environment's key on some of these paths too
	case asked == "":
		login = "" // some calls are made without a login: none is added
	case l.held.Access == "":
		return errors.New("this sandbox has no Claude login: its owner has to sign it in")
	default:
		login = l.held.Access
	}
	if login != "" {
		r.Header.Set("Authorization", "Bearer "+login)
	}
	if device != "" && device == l.held.Device.Given {
		r.Header.Set("X-Trusted-Device-Token", l.held.Device.Real)
	}
	d := &doing{call: c}
	if r.URL.Path == devices { // two at once would each get one, and only the last would be kept
		l.adds = true
		d.next = func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.adds = false
		}
	}
	d.in(r)
	return nil
}

var (
	errEnvironment = errors.New("this environment is not one that Anthropic gave to this sandbox")
	errSession     = errors.New("this session is not one that Anthropic gave to this sandbox")
)

func (l *Login) judgeAPI(r *http.Request, body []byte) (string, error) {
	d, err := doingOf(r)
	if err != nil {
		return "", err
	}
	switch d.body {
	case question:
		return judgeQuestion(body)
	case own, created, moved:
		return "", l.judgeOwn(body, d.body)
	}
	return "", nil
}

// judgeQuestion refuses the one part of a question that would open another way out with the account's name on it: MCP servers
// that Anthropic calls. It names the tools that Anthropic runs, for the log, and says when it is given an address to read.
func judgeQuestion(body []byte) (string, error) {
	all, err := object(body)
	if err != nil {
		return "", err
	}
	for name, value := range all {
		if strings.Contains(strings.ToLower(name), "mcp") && value.Kind() != 'n' && string(value) != "[]" {
			return "", errors.New("a question names no MCP server for Anthropic to call: set it up in the sandbox instead")
		}
	}
	var offered []struct {
		Type string `json:"type"`
	}
	if v := all["tools"]; len(v) > 0 && json.Unmarshal(v, &offered) != nil {
		return "", errors.New("the tools of this question cannot be read")
	}
	used := map[string]bool{}
	for _, tool := range offered {
		for _, name := range tools {
			if strings.HasPrefix(tool.Type, name) {
				used[name] = true
			}
		}
	}
	reads := false
	for _, said := range []jsontext.Value{all["messages"], all["system"]} {
		if len(said) == 0 {
			continue
		}
		err := each(said, func(name, value string) error { // of an image or a document, wherever it is
			reads = reads || name == "type" && value == "url"
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	var asks []string
	if len(used) > 0 {
		asks = append(asks, "Anthropic's tools: "+strings.Join(slices.Sorted(maps.Keys(used)), ", "))
	}
	if reads {
		asks = append(asks, "an address for Anthropic to read")
	}
	return strings.Join(asks, "; "), nil
}

// id finds an environment or a session in a text, by the look of Anthropic's: a branch can be named env_setup.
var id = regexp.MustCompile(`\b(env|cse|session)_[0-9][0-9A-Za-z]{15,}`)

// owns refuses an environment or a session that Anthropic did not give to this sandbox. It is called with the lock.
func (l *Login) owns(one string) error {
	switch kind, _, _ := strings.Cut(one, "_"); {
	case kind == "cse" || kind == "session":
		if !slices.Contains(l.held.Sessions, bare(one)) {
			return errSession
		}
	case !slices.Contains(l.held.Environments, one):
		return errEnvironment
	}
	return nil
}

// judgeOwn refuses a body that names an environment or a session of another sandbox, or of mine, and a new session that is not
// put in an environment of this sandbox.
func (l *Login) judgeOwn(body []byte, as bodyOf) error {
	if len(body) == 0 && as != created {
		return nil
	}
	all, err := object(body)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err = each(body, func(name, value string) error {
		field := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
		switch {
		case value == "":
			return nil
		case strings.HasPrefix(field, "environmentid"):
			return l.owns(value)
		case strings.HasPrefix(field, "sessionid") && as == moved && !slices.Contains(l.held.Sessions, bare(value)):
			return errSession
		case strings.HasPrefix(field, "sessionid") && given.MatchString(value):
			return l.owns(value)
		}
		for _, one := range id.FindAllString(value, -1) {
			if err := l.owns(one); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && as == created && !slices.Contains(l.held.Environments, placeOf(all)) {
		return errors.New("a session is created only in this sandbox's own environment: a cloud session is not for a sandbox")
	}
	return err
}

// placeOf gives the environment that a new session is put in, from the one field where F2 saw Claude Code name it. An id
// anywhere else, such as in the title, does not say where the session runs.
func placeOf(all map[string]jsontext.Value) string {
	in, err := object(all["bridge"])
	if err != nil {
		return ""
	}
	return text(in["environment_id"])
}

const (
	helloPath  = "/v1/oauth/hello"
	tokenPath  = "/v1/oauth/token"        //nolint:gosec // a path, not a login
	revokePath = "/v1/oauth/token/revoke" //nolint:gosec // the same
)

func (l *Login) admitToken(r *http.Request) error {
	path, d := r.URL.EscapedPath(), &doing{}
	strip(r)
	switch {
	case r.Method == http.MethodPost && (path == tokenPath || path == revokePath) && r.URL.RawQuery == "":
		r.Header.Set("Accept-Encoding", "identity")
		d.token = path
		if path == tokenPath { // before its body: nothing that other requests need is held by one that waits
			next, err := l.alone(r.Context())
			if err != nil {
				return err
			}
			d.next = next
		}
	case path != helloPath && strings.Contains(strings.ToLower(r.URL.Path), "oauth"):
		return errors.New("only Claude Code's sign-in, its renewal and its logout pass there")
	default: // the check that Claude Code makes at its first start, and the documentation: read, without a login
		if err := proxy.AdmitRead(r); err != nil {
			return err
		}
	}
	d.in(r)
	return nil
}

// alone waits for the sign-in or the renewal on its way, and gives what lets the next one go.
func (l *Login) alone(ctx context.Context) (next func(), err error) {
	select {
	case l.turn <- struct{}{}:
		if ctx.Err() == nil {
			return sync.OnceFunc(func() { <-l.turn }), nil
		}
		<-l.turn // the sandbox left while it waited: nothing starts for it anymore
	case <-ctx.Done():
	}
	return nil, errors.New("another sign-in or renewal of the Claude login is on its way")
}

// AnswerTime is how long Anthropic may take to answer a sign-in or a renewal.
const AnswerTime = time.Minute

// Finish waits for the sign-in or the renewal on its way, whose answer is then saved, and lets no other one go. The process
// that holds the login must not end before: Anthropic gives a login once.
func (l *Login) Finish() {
	select {
	case l.turn <- struct{}{}:
	case <-time.After(AnswerTime + 5*time.Second): // it is not to happen, and a proxy has to stop
	}
}

var errUnknown = errors.New("this login is not the one that this sandbox was given: its owner has to sign it in again")

// judgeToken puts the real login in a renewal or a logout that names a placeholder of it, and lets a sign-in through while one
// is open.
func (l *Login) judgeToken(r *http.Request, body []byte) (string, error) {
	d, err := doingOf(r)
	if err != nil {
		return "", err
	}
	all, err := object(body)
	if err != nil {
		return "", err
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return "", errors.New("a sign-in, a renewal and a logout are JSON here") // Anthropic could read another one in it
	}
	if d.token == tokenPath {
		// It goes to its end, and its answer is kept, whether the sandbox waits for it or not: Anthropic gives a login once, and
		// the one before no longer works.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), AnswerTime)
		// Go's client tells of the connection before it writes there. It tells of the headers from another goroutine, which can
		// be too late for ended.
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { d.sent.Store(true) }})
		*r = *r.WithContext(ctx)
		d.end = cancel
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	d.client = text(all["client_id"])
	field, login, asks := "refresh_token", "", "a renewal"
	if d.token == revokePath {
		field, asks = "token", "a logout"
	} else {
		switch text(all["grant_type"]) {
		case "authorization_code":
			changed, err := l.signIn(all)
			if err != nil {
				return "a sign-in", err
			}
			d.signIn = l.open
			send(r, changed)
			return "a sign-in", l.await(d)
		case "refresh_token":
		default:
			return "", errors.New("only a sign-in with a code and a renewal pass there")
		}
	}
	token := text(all[field])
	switch {
	case slices.Contains(l.held.RefreshGiven, token):
		login = l.held.Refresh
		if d.token == revokePath {
			d.ends = login
		}
	case d.token == revokePath && slices.Contains(l.held.AccessGiven, token):
		login = l.held.Access
	}
	if login == "" {
		return asks, errUnknown
	}
	if all[field], err = json.Marshal(login); err != nil {
		return asks, errUnknown
	}
	if l.held.Client != "" { // with another one, Anthropic could refuse a login that works
		d.client = l.held.Client
		if all["client_id"], err = json.Marshal(d.client); err != nil {
			return asks, errUnknown
		}
	}
	changed, err := json.Marshal(all, json.Deterministic(true))
	if err != nil {
		return asks, errUnknown
	}
	if d.token == tokenPath {
		if err := l.await(d); err != nil {
			return asks, err
		}
	}
	send(r, changed)
	return asks, nil
}

// doubt is what says that an answer was not seen: of a sign-in, or of a renewal.
func (l *Login) doubt(d *doing) *bool {
	if d.signIn != nil {
		return &l.held.Lost
	}
	return &l.held.Cut
}

// await notes that Anthropic may give a login, before it is asked for one: if its answer is never seen, the logout knows.
func (l *Login) await(d *doing) error {
	doubt := l.doubt(d)
	d.cut, *doubt = *doubt, true
	err := l.save()
	if err != nil { // nor would its answer be
		*doubt = d.cut
		d.unused()
	}
	d.noted = err == nil
	return err
}

// unused lets the code of a sign-in that never left be sent again: Anthropic did not take it.
func (d *doing) unused() {
	if d.signIn != nil {
		d.signIn.used = false
	}
}

// forgo takes back the note of await for a request that never left, since Anthropic gave nothing for it. The note of one
// before it stays.
func (l *Login) forgo(d *doing) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d.unused()
	*l.doubt(d), d.noted = d.cut, false
	_ = l.save() // or after a restart, the logout says that it does not know
}

// signIn gives the body of a sign-in with the owner's code, its verifier and its state in the place of the sandbox's own.
func (l *Login) signIn(asked map[string]jsontext.Value) ([]byte, error) {
	o := l.open
	if o == nil || o.used || o.Given == "" {
		return nil, errors.New("no sign-in is open: the sandbox's owner opens one, and signs in")
	}
	if subtle.ConstantTimeCompare([]byte(text(asked["code"])), []byte(o.Given)) != 1 {
		return nil, errors.New("only the code that the sandbox's owner just gave passes")
	}
	o.used = true // Anthropic takes a code once
	// The last two are the code's too: Anthropic refuses others than those of the link.
	return json.Marshal(map[string]string{
		"grant_type": "authorization_code", "code": o.Real, "code_verifier": o.Verifier, "state": o.State,
		"client_id": text(asked["client_id"]), "redirect_uri": text(asked["redirect_uri"]),
	}, json.Deterministic(true))
}

// send replaces the body of a request.
func send(r *http.Request, body []byte) {
	r.Header.Del("Content-Encoding") // it was decompressed
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
}

const maxAnswer = 4 << 20 // bytes of an answer that is read whole

// whole reads an answer whose content the sandbox may only get once it was looked at.
func whole(a *http.Response) ([]byte, error) {
	if code := a.Header.Get("Content-Encoding"); code != "" && !strings.EqualFold(code, "identity") {
		return nil, errors.New("this answer of Anthropic's is compressed, so it cannot be read before the sandbox gets it")
	}
	b, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer+1))
	_ = a.Body.Close()
	switch {
	case err != nil:
		return nil, errors.New("this answer of Anthropic's was cut")
	case len(b) > maxAnswer:
		return nil, fmt.Errorf("this answer of Anthropic's is over %d MB, so it cannot be read before the sandbox gets it", maxAnswer>>20)
	}
	return b, nil
}

func replace(a *http.Response, before, after []byte) {
	a.Body = io.NopCloser(bytes.NewReader(after))
	if !bytes.Equal(before, after) {
		a.ContentLength, a.TransferEncoding = int64(len(after)), nil
		a.Header.Set("Content-Length", strconv.Itoa(len(after)))
	}
}

func worked(status int) bool { return status >= 200 && status < 300 }

func denied(status int) bool { return status >= 400 && status < 500 }

func isJSON(a *http.Response) bool {
	kind, _, err := mime.ParseMediaType(a.Header.Get("Content-Type"))
	return err != nil || strings.HasSuffix(kind, "json")
}

func (l *Login) answerAPI(a *http.Response) error {
	l.cleanHeaders(a.Header)
	d, err := doingOf(a.Request)
	if err != nil {
		return err
	}
	if d.answer == streams {
		return nil
	}
	body, err := whole(a)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := body
	switch {
	case len(bytes.TrimSpace(body)) == 0:
	case d.answer == gives && worked(a.StatusCode):
		if out, err = l.keepRemote(body, d.call, a.Request.URL.Path); err != nil {
			return err
		}
	default:
		if worked(a.StatusCode) && isJSON(a) && each(body, func(string, string) error { return nil }) != nil {
			return errors.New("this answer of Anthropic's cannot be read")
		}
		if err := l.clean(body, d.answer == gives); err != nil {
			return err
		}
	}
	replace(a, body, out)
	return nil
}

func (l *Login) answerToken(a *http.Response) error {
	l.cleanHeaders(a.Header)
	d, err := doingOf(a.Request)
	if err != nil || d.token == "" {
		return err
	}
	d.sent.Store(true) // whatever carried it
	if d.next != nil {
		defer d.next() // the sandbox can take its time to read the answer
	}
	body, err := whole(a)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if d.ends != "" && d.ends == l.held.Refresh && worked(a.StatusCode) { // kept all the same: destroy checks that it is refused
		l.held.Revoked, l.held.Refused = true, true
		_ = l.save() // or after a restart, the next renewal says it
	}
	out := body
	if d.token == tokenPath && worked(a.StatusCode) {
		if out, err = l.keepLogin(body, d); err != nil {
			return err
		}
	} else if err := l.clean(body, true); err != nil {
		return err
	}
	if d.token == tokenPath && denied(a.StatusCode) { // nothing was given
		*l.doubt(d) = d.cut
		l.held.Refused = l.held.Refused || d.signIn == nil && dead(a.StatusCode, body)
		_ = l.save() // or the logout says that it does not know
	}
	replace(a, body, out)
	return nil
}
