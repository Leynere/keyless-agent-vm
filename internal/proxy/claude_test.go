package proxy_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/agent/claudecode"
	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

// Built here, so that no text that looks like a token is in the repo.
var (
	claudeLogin = "sk-" + "ant-" + "oat01-" + strings.Repeat("R", 60)
	claudeLate  = "sk-" + "ant-" + "oat01-" + strings.Repeat("L", 60)
	claudeRenew = "sk-" + "ant-" + "ort01-" + strings.Repeat("Y", 60)
	claudeKey   = "sk-" + "ant-" + "oat01-" + strings.Repeat("K", 60)
)

type vault struct {
	mu sync.Mutex
	b  []byte
}

func (v *vault) Load() ([]byte, error) { v.mu.Lock(); defer v.mu.Unlock(); return v.b, nil }
func (v *vault) Save(b []byte) error   { v.mu.Lock(); defer v.mu.Unlock(); v.b = b; return nil }
func (v *vault) Delete() error         { return v.Save(nil) }

// anthropic is a fake one, that notes what it receives.
type anthropic struct {
	mu   sync.Mutex
	got  []string
	next chan struct{} // for the second piece of a stream, or the login of a slow renewal
}

func (a *anthropic) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.got = append(a.got, r.Method+" "+r.Host+r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(body))
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/oauth/token":
		if strings.Contains(string(body), "wrong") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		if strings.Contains(string(body), "cut") {
			panic(http.ErrAbortHandler)
		}
		if strings.Contains(string(body), "slow") {
			<-a.next
			_, _ = fmt.Fprintf(w, `{"access_token":%q}`, claudeLate)
			return
		}
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"refresh_token":%q}`, claudeLogin, claudeRenew)
	case "/v1/environments/bridge":
		_, _ = fmt.Fprintf(w, `{"environment_id":"env_mine","environment_secret":%q}`, claudeKey)
	case "/api/oauth/profile":
		_, _ = fmt.Fprintf(w, `{"x":%q}`, claudeLogin)
	case "/v1/messages":
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: 1\n\n")
		_ = http.NewResponseController(w).Flush()
		<-a.next
		_, _ = io.WriteString(w, "data: 2\n\n")
	default:
		_, _ = io.WriteString(w, `{}`)
	}
}

func (a *anthropic) last() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.got) == 0 {
		return ""
	}
	return a.got[len(a.got)-1]
}

const signIn = "https://platform.claude.com/v1/oauth/token"

func serve(t *testing.T, a *anthropic) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(a)
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func field(t *testing.T, body, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, `"`+name+`":"`)
	if !ok {
		t.Fatalf("no %s in %s", name, body)
	}
	value, _, _ := strings.Cut(rest, `"`)
	return value
}

// opened opens a sign-in with the owner's code, and gives what the sandbox sends for it.
func opened(login *claudecode.Login, code string) string {
	c, _ := claudecode.ReadCode(code+"#the-real-state", "the-verifier")
	login.OpenSignIn(c)
	return `{"grant_type":"authorization_code","client_id":"c","code":"` + c.Given + `"}`
}

// Through the whole proxy: a sign-in, then what a sandbox does with it.
func TestClaudeLogin(t *testing.T) {
	fake := &anthropic{next: make(chan struct{})}
	server := httptest.NewUnstartedServer(fake)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	login, err := claudecode.New(&vault{}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	l := proxy.NewLab(t, server, func(c *proxy.Config) { c.Rules, c.MaxBody = login.Rules(), 1<<20 })
	const api = "https://api.anthropic.com"
	json := []string{"Content-Type", "application/json"}

	if status, body := l.Send("POST", signIn, `{"grant_type":"authorization_code","client_id":"c","code":"x"}`, json...); status != 403 || !strings.Contains(body, "no sign-in is open") {
		t.Fatalf("a sign-in that nobody opened: %d %s", status, body)
	}
	if status, _ := l.Send("POST", signIn, opened(login, "the-wrong-code"), json...); status != 400 {
		t.Fatalf("a wrong code: %d", status)
	}
	status, body := l.Send("POST", signIn, opened(login, "the-real-code"), json...)
	if status != 200 || !strings.Contains(fake.last(), "the-real-code") || strings.Contains(body, claudeLogin) || strings.Contains(body, claudeRenew) {
		t.Fatalf("a sign-in: %d %s", status, body)
	}
	bearer := []string{"Authorization", "Bearer " + field(t, body, "access_token")}
	renew := `{"grant_type":"refresh_token","refresh_token":"` + field(t, body, "refresh_token") + `"}`
	if status, body := l.Send("POST", signIn, renew, json...); status != 200 || strings.Contains(body, claudeRenew) || !strings.Contains(fake.last(), claudeRenew) {
		t.Errorf("a renewal: %d %s", status, body)
	}

	status, body = l.Send("POST", api+"/v1/environments/bridge", `{"max_sessions":1}`, bearer...)
	if status != 200 || !strings.Contains(fake.last(), "Bearer "+claudeLogin) {
		t.Fatalf("an environment: %d %s", status, body)
	}
	key := field(t, body, "environment_secret")
	if status, _ := l.Send("GET", api+"/v1/environments/env_mine/work/poll", "", "Authorization", "Bearer "+key); status != 200 || key == claudeKey || !strings.Contains(fake.last(), "Bearer "+claudeKey) {
		t.Errorf("a poll with its key: %d", status)
	}
	if status, body := l.Send("GET", api+"/api/oauth/profile", "", bearer...); status != 502 || strings.Contains(body, claudeLogin) || !strings.Contains(body, "holds a secret") {
		t.Errorf("an answer with a secret: %d %s", status, body)
	}
	if status, _ := l.Send("GET", "https://platform.claude.com/v1/oauth/hello", "", bearer...); status != 200 || strings.Contains(fake.last(), "Bearer") {
		t.Errorf("the check of the first start: %d, %s", status, fake.last())
	}

	before := fake.last()
	for _, to := range []string{
		api + "/v1/code/sessions?limit=1", "https://api.anthropic.com./v1/code/sessions", "https://API.anthropic.com/v1/code/sessions", api + "/v1/messages/../code/sessions",
		api + "/v1/code%2fsessions", api + "/v1//code/sessions", "http://api.anthropic.com/v1/models", "https://api.anthropic.com:8443/v1/models", "https://mcp-proxy.anthropic.com/x",
	} {
		if status, body := l.Send("GET", to, "", bearer...); status != 403 || !strings.Contains(body, `"permission_error"`) {
			t.Errorf("%s: %d %s", to, status, body)
		}
	}
	var small bytes.Buffer
	pack := gzip.NewWriter(&small)
	_, _ = io.WriteString(pack, `{"mcp_servers":[{"url":"x"}]}`)
	_ = pack.Close()
	if status, body := l.Send("POST", api+"/v1/messages", small.String(), append(bearer, "Content-Encoding", "gzip")...); status != 403 || !strings.Contains(body, "MCP server") {
		t.Errorf("a compressed question: %d %s", status, body)
	}
	if status, _ := l.Send("POST", api+"/v1/messages", `{"x":"`+strings.Repeat("a", 1<<20)+`"}`, bearer...); status != 403 {
		t.Errorf("a question over the size that is held: %d", status)
	}
	if fake.last() != before {
		t.Errorf("Anthropic received %s", fake.last())
	}

	// A question holds what the agent read, forbidden values included, and its answer comes piece by piece.
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, api+"/v1/messages", strings.NewReader(`{"messages":["`+proxy.Value+`"]}`))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(bearer[0], bearer[1])
	answer, err := l.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close() //nolint:errcheck // only read
	pieces := bufio.NewReader(answer.Body)
	if line, err := pieces.ReadString('\n'); err != nil || line != "data: 1\n" {
		t.Fatalf("the first piece: %q %v", line, err)
	}
	close(fake.next)
	if rest, err := io.ReadAll(pieces); err != nil || !strings.Contains(string(rest), "data: 2") {
		t.Errorf("the rest: %q %v", rest, err)
	}
	if found := l.Stop(); found != nil {
		t.Errorf("a question stopped the sandbox: %v", found)
	}
	log := l.Log()
	for _, secret := range []string{claudeLogin, claudeRenew, claudeKey, "kavmplaceholder", url.QueryEscape(key)} {
		if strings.Contains(log, secret) {
			t.Error("a secret or its placeholder is in the log")
		}
	}
	if !strings.Contains(log, `"path":"/v1/environments/env_mine/work/poll"`) {
		t.Error("the path of a call is not in the log")
	}
}

// Anthropic gives a renewed login once: it is kept even when the sandbox has left, and was stopped, before it came.
func TestRenewalGoesOn(t *testing.T) {
	fake := &anthropic{next: make(chan struct{})}
	server := serve(t, fake)
	kept := &vault{}
	login, err := claudecode.New(kept, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	l := proxy.NewLab(t, server, func(c *proxy.Config) { c.Rules = login.Rules() })
	_, body := l.Send("POST", signIn, opened(login, "the-real-code"), "Content-Type", "application/json")
	renew := `{"grant_type":"refresh_token","scope":"slow","refresh_token":"` + field(t, body, "refresh_token") + `"}`
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	left := make(chan error, 1)
	go func() {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, signIn, strings.NewReader(renew))
		if err == nil {
			r.Header.Set("Content-Type", "application/json")
			var a *http.Response
			if a, err = l.Client().Do(r); err == nil {
				_ = a.Body.Close()
			}
		}
		left <- err
	}()
	until := func(what string, done func() bool) {
		t.Helper()
		for range 500 {
			if done() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(what)
	}
	until("the renewal did not leave", func() bool { return strings.Contains(fake.last(), "slow") })
	leave()
	if err := <-left; err == nil {
		t.Fatal("the sandbox did not leave")
	}
	_, _ = l.Send("GET", "https://platform.claude.com/"+proxy.Value, "")
	if l.Stop() == nil {
		t.Fatal("the sandbox goes on")
	}
	close(fake.next)
	until("the new login is lost", func() bool { b, _ := kept.Load(); return strings.Contains(string(b), claudeLate) })
}

// The logout is in doubt after a sign-in that Anthropic may have received, and only then.
func TestSignInThatNeverLeft(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		for what, code := range map[string]string{"no connection": "the-real-code", "the sandbox left": "the-real-code", "no answer": "the-cut-code"} {
			t.Run(fmt.Sprintf("%s, HTTP/2 %v", what, http2), func(t *testing.T) {
				fake := &anthropic{}
				server := httptest.NewUnstartedServer(fake)
				server.EnableHTTP2 = http2
				server.StartTLS()
				t.Cleanup(server.Close)
				kept := &vault{}
				login, err := claudecode.New(kept, http.DefaultClient)
				if err != nil {
					t.Fatal(err)
				}
				ctx, leave := context.WithCancel(t.Context())
				defer leave()
				rules, noted := login.Rules(), false
				rule := rules["platform.claude.com"]
				judge := rule.Body
				rule.Body = func(r *http.Request, body []byte) (string, error) {
					sandbox := r.Context()
					asks, err := judge(r, body)
					b, _ := kept.Load()
					noted = strings.Contains(string(b), `"lost":true`)
					if what == "the sandbox left" { // between this check and the forwarding
						leave()
						<-sandbox.Done()
					}
					return asks, err
				}
				l := proxy.NewLab(t, server, func(c *proxy.Config) { c.Rules = rules })
				if what == "no connection" {
					server.Close()
				}
				r, err := http.NewRequestWithContext(ctx, http.MethodPost, signIn, strings.NewReader(opened(login, code)))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Content-Type", "application/json")
				if a, err := l.Client().Do(r); err == nil {
					_ = a.Body.Close()
					if a.StatusCode != http.StatusBadGateway {
						t.Errorf("the sandbox gets %d", a.StatusCode)
					}
				}
				err = login.Logout(t.Context()) // it waits for the end of the sign-in
				if !noted {
					t.Error("the sign-in is not noted before it leaves")
				}
				left, _ := kept.Load()
				if what == "no answer" {
					if err == nil || !strings.Contains(err.Error(), "claude.ai") || len(left) == 0 || fake.last() == "" {
						t.Errorf("the logout says %v", err)
					}
				} else if err != nil || len(left) > 0 || fake.last() != "" {
					t.Errorf("the logout says %v, and Anthropic received %q", err, fake.last())
				}
			})
		}
	}
}

// Renewals that wait for each other keep nothing that other requests need.
func TestRenewalsWaiting(t *testing.T) {
	fake := &anthropic{next: make(chan struct{})}
	server := serve(t, fake)
	login, err := claudecode.New(&vault{}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	l := proxy.NewLab(t, server, func(c *proxy.Config) { c.Rules = login.Rules() })
	json := []string{"Content-Type", "application/json"}
	_, body := l.Send("POST", signIn, opened(login, "the-real-code"), json...)
	renew := `{"grant_type":"refresh_token","scope":"slow","refresh_token":"` + field(t, body, "refresh_token") + `"}`
	var all sync.WaitGroup
	const renewals = 20
	for range renewals {
		all.Go(func() {
			if status, body := l.Send("POST", signIn, renew, json...); status != 200 {
				t.Errorf("a renewal that waited: %d %s", status, body)
			}
		})
	}
	time.Sleep(300 * time.Millisecond) // for them to wait
	done := make(chan int, 1)
	go func() {
		status, _ := l.Send("POST", "https://api.anthropic.com/v1/messages/count_tokens", "{}", json...)
		done <- status
	}()
	select {
	case status := <-done:
		if status != 200 {
			t.Errorf("another request: %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Error("another request waits for the renewals")
	}
	close(fake.next)
	all.Wait()
}

// A rule can give a request its own time: when it is over, nothing says that the sandbox is stopped.
func TestOwnTime(t *testing.T) {
	server := serve(t, &anthropic{})
	l := proxy.NewLab(t, server, func(c *proxy.Config) {
		c.Rules = map[string]*proxy.Rule{"api.anthropic.com": {Admit: func(r *http.Request) error {
			over, end := context.WithCancel(r.Context())
			end()
			*r = *r.WithContext(over)
			return nil
		}}}
	})
	if status, body := l.Send("GET", "https://api.anthropic.com/x", ""); status != 502 || strings.Contains(body, "forbidden value") {
		t.Errorf("%d %s", status, body)
	}
}

// Everything else than a question to the provider is still checked against the forbidden values, its sign-in included.
func TestForbiddenValueInSignIn(t *testing.T) {
	server := serve(t, &anthropic{})
	login, err := claudecode.New(&vault{}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	opened(login, "the-real-code")
	l := proxy.NewLab(t, server, func(c *proxy.Config) { c.Rules = login.Rules() })
	if status, _ := l.Send("POST", signIn, `{"grant_type":"authorization_code","code":"`+proxy.Value+`"}`, "Content-Type", "application/json"); status != 403 {
		t.Errorf("a value in a sign-in: %d", status)
	}
	if l.Stop() == nil {
		t.Error("the sandbox goes on")
	}
}
