package claudecode

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

// Built here, so that no text that looks like a token is in the repo.
var (
	bearer    = "sk-" + "ant-"
	realLogin = bearer + "oat01-" + strings.Repeat("R", 60)
	realNew   = bearer + "oat01-" + strings.Repeat("N", 60)
	realRenew = bearer + "ort01-" + strings.Repeat("Y", 60)
	realNext  = bearer + "ort01-" + strings.Repeat("M", 60)
	realKey   = bearer + "oat01-" + strings.Repeat("K", 60)
	realSes   = bearer + "si-" + jwt(`{"exp":1798761600}`, "S")
	opaqueOne = "opaque-one?>"
	realDev   = "device-" + strings.Repeat("D", 40)
)

func jwt(claims, signature string) string {
	code := base64.RawURLEncoding.EncodeToString
	return code([]byte(`{"alg":"ES256"}`)) + "." + code([]byte(claims)) + "." + strings.Repeat(signature, 60)
}

const (
	api    = "https://" + apiHost
	tokens = "https://" + tokenHost + tokenPath
	myEnv  = "env_01mine00000000000000"
	mySes  = "01mine00000000000000"
	noEnv  = "env_01other0000000000000"
	noSes  = "session_01other0000000000000"
)

// invalid is what Anthropic answers to a renewal of a login that no longer works.
const invalid = `{"error":"invalid_grant"}`

type memory struct {
	b      []byte
	broken bool
	kept   bool // it cannot be deleted
}

func (m *memory) Load() ([]byte, error) { return m.b, nil }
func (m *memory) Save(b []byte) error {
	if m.broken {
		return errors.New("no keychain at C:/the/owner's")
	}
	m.b = slices.Clone(b)
	return nil
}
func (m *memory) Delete() error {
	if m.kept {
		return errors.New("busy")
	}
	m.b = nil
	return nil
}

// box is a sandbox whose requests go through the rules, then to a fake Anthropic.
type box struct {
	t      testing.TB
	login  *Login
	store  *memory
	rules  map[string]*proxy.Rule
	answer http.HandlerFunc // nil for an empty object
	got    []*http.Request  // what Anthropic received
	bodies []string
}

func newBox(t testing.TB) *box {
	t.Helper()
	b := &box{t: t, store: &memory{}}
	b.load()
	l := b.login
	l.held = secrets{
		grant: grant{Access: realLogin, Refresh: realRenew, Client: "the-client"}, AccessGiven: []string{placeholder(realLogin)}, RefreshGiven: []string{placeholder(realRenew)},
		Environments: []string{myEnv}, Sessions: []string{mySes},
	}
	if err := l.save(); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *box) load() {
	b.t.Helper()
	l, err := New(b.store, http.DefaultClient)
	if err != nil {
		b.t.Fatal(err)
	}
	b.login, b.rules = l, l.Rules()
}

func (b *box) says(status int, body string) {
	b.answer = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

type result struct {
	refused, blocked error // by the rule of the request, and by the one of its answer
	asks             string
	sent             *http.Request
	body             string // sent
	answer           string
	header           http.Header
}

func (b *box) send(method, to, body string, headers ...string) result {
	b.t.Helper()
	r, err := http.NewRequestWithContext(b.t.Context(), method, to, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for pair := range slices.Chunk(headers, 2) {
		if pair[0] == "Content-Type" {
			r.Header.Del(pair[0])
		}
		r.Header.Add(pair[0], pair[1])
	}
	rule := b.rules[r.URL.Host]
	if rule == nil {
		b.t.Fatalf("no rule for %s", r.URL.Host)
	}
	if rule.Ended != nil {
		defer func() { rule.Ended(r) }()
	}
	var out result
	if out.refused = rule.Admit(r); out.refused != nil {
		return out
	}
	if hasBody(method) || body != "" {
		if out.asks, out.refused = rule.Body(r, []byte(body)); out.refused != nil {
			return out
		}
	}
	sent, _ := io.ReadAll(r.Body)
	out.sent, out.body = r, string(sent)
	b.got, b.bodies = append(b.got, r), append(b.bodies, out.body)
	w := httptest.NewRecorder()
	if b.answer == nil {
		b.says(200, "{}")
	}
	b.answer(w, r)
	a := w.Result()
	a.Request = r
	if out.blocked = rule.Answer(a); out.blocked != nil {
		return out
	}
	text, _ := io.ReadAll(a.Body)
	out.answer, out.header = string(text), a.Header
	if n := a.Header.Get("Content-Length"); n != "" && n != fmt.Sprint(len(text)) {
		b.t.Errorf("an answer of %d bytes says %s", len(text), n)
	}
	return out
}

func auth(token string) []string { return []string{"Authorization", "Bearer " + token} }

// mine is the placeholder of the login, as the sandbox sends it.
func (b *box) mine() []string {
	b.login.mu.Lock()
	defer b.login.mu.Unlock()
	return auth(b.login.held.AccessGiven[0])
}

func (b *box) key() []string {
	b.login.mu.Lock()
	defer b.login.mu.Unlock()
	return auth(b.login.give(realKey))
}

func with(all ...[]string) []string { return slices.Concat(all...) }

func passed(t *testing.T, what string, r result) {
	t.Helper()
	if r.refused != nil || r.blocked != nil {
		t.Errorf("%s: %v %v", what, r.refused, r.blocked)
	}
}

func refused(t *testing.T, what string, r result, why string) {
	t.Helper()
	if r.refused == nil || !strings.Contains(r.refused.Error(), why) {
		t.Errorf("%s: %v, not %q", what, r.refused, why)
	}
}

func blocked(t *testing.T, what string, r result) {
	t.Helper()
	if r.refused != nil || r.blocked == nil {
		t.Errorf("%s: %v, and passes the answer %q", what, r.refused, r.answer)
	}
}

func TestLoginAdded(t *testing.T) {
	b := newBox(t)
	for what, token := range map[string]string{"the placeholder": b.mine()[1][7:], "somebody else's": bearer + "oat01-" + strings.Repeat("F", 60), "any word": "x"} {
		r := b.send("POST", api+"/v1/messages?beta=true", `{"messages":[]}`, auth(token)...)
		passed(t, what, r)
		if got := r.sent.Header.Values("Authorization"); !slices.Equal(got, []string{"Bearer " + realLogin}) {
			t.Errorf("%s: %q", what, got)
		}
	}
	// Claude Code asks for these two without a login, F2 saw.
	for _, path := range []string{"/api/web/domain_info?domain=example.com", "/api/hello"} {
		r := b.send("GET", api+path, "")
		passed(t, path, r)
		if r.sent.Header.Get("Authorization") != "" {
			t.Errorf("%s: a login that it did not ask for", path)
		}
	}
	b.login.held.Access = ""
	refused(t, "no login held", b.send("GET", api+"/v1/models", "", auth("x")...), "sign it in")
}

func TestHeaders(t *testing.T) {
	b := newBox(t)
	foreign := bearer + "api03-" + strings.Repeat("F", 60)
	r := b.send("POST", api+"/v1/messages", "{}", with(b.mine(), []string{
		"X-Api-Key", foreign, "Cookie", "a=b", "Anthropic-Api-Key", "x", "Anthropic-Organization-Id", "x", "Proxy-Thing", "x", "X-Claude-Other", foreign,
		"X-Trusted-Device-Token", "x", "Anthropic-Version", "2023-06-01", "Anthropic-Beta", "one", "X-App", "cli", "User-Agent", "claude", "X-Stainless-Lang", "js",
	})...)
	passed(t, "a question", r)
	got := slices.Sorted(maps.Keys(r.sent.Header))
	if want := []string{"Anthropic-Beta", "Anthropic-Version", "Authorization", "Content-Type", "User-Agent", "X-App", "X-Stainless-Lang"}; !slices.Equal(got, want) {
		t.Errorf("%q leave", got)
	}
	b.answer = func(w http.ResponseWriter, _ *http.Request) {
		for name, value := range map[string]string{"Set-Cookie": "a=b", "Location": "https://example.com/?x=" + realLogin, "X-Other": foreign, "X-Kept": "x"} {
			w.Header().Set(name, value)
		}
	}
	for _, c := range [][3]string{{"GET", api + "/v1/models", ""}, {"POST", api + "/v1/messages", "{}"}, {"GET", "https://" + tokenHost + helloPath, ""}} {
		r := b.send(c[0], c[1], c[2], b.mine()...)
		passed(t, c[1], r)
		if got := slices.Sorted(maps.Keys(r.header)); !slices.Equal(got, []string{"X-Kept"}) {
			t.Errorf("%s: %q enter the sandbox", c[1], got)
		}
	}
}

const nobody = "00000000-0000-4000-8000-000000000000"

// What F2 saw Claude Code do must pass.
func TestCallsThatPass(t *testing.T) {
	b := newBox(t)
	account, key := b.mine(), b.key()
	for _, c := range []struct {
		method, path, body string
		login              []string
		want               string
	}{
		{"POST", "/v1/messages/count_tokens", "{}", account, realLogin},
		{"GET", "/v1/models?limit=1", "", account, realLogin},
		{"GET", "/v1/models/claude-x.1", "", account, realLogin},
		{"GET", "/v1/oauth/hello", "", account, realLogin},
		{"GET", "/api/claude_cli/bootstrap", "", account, realLogin},
		{"GET", "/api/claude_code/settings", "", account, realLogin},
		{"GET", "/api/claude_code/policy_limits", "", account, realLogin},
		{"GET", "/api/claude_code/organizations/metrics_enabled", "", account, realLogin},
		{"GET", "/api/claude_code_penguin_mode", "", account, realLogin},
		{"GET", "/api/oauth/profile", "", account, realLogin},
		{"GET", "/api/oauth/account/settings", "", account, realLogin},
		{"POST", "/api/oauth/validate", "{}", account, realLogin},
		{"GET", "/api/organization/claude_code_first_token_date", "", account, realLogin},
		{"GET", "/api/organizations/" + nobody + "/model_selector/cc", "", account, realLogin},
		{"POST", "/api/eval/" + flagsKey, "{}", account, realLogin},
		{"POST", "/api/auth/trusted_devices", `{"display_name":"x"}`, account, realLogin},
		{"POST", "/v1/environments/bridge", `{"directory":"/home/a/session_manager","branch":"env_setup","environment_id":"` + myEnv + `"}`, account, realLogin},
		{"POST", "/v1/environments/bridge", `{"environment_id":null}`, account, realLogin},
		{"DELETE", "/v1/environments/bridge/" + myEnv, "", account, realLogin},
		{"DELETE", "/v1/environments/bridge/" + myEnv, "", key, realKey},
		{"POST", "/v1/environments/bridge/" + myEnv + "/offline", "", account, realLogin},
		{"POST", "/v1/environments/" + myEnv + "/bridge/reconnect", `{"session_id":"session_` + mySes + `"}`, key, realKey},
		{"GET", "/v1/environments/" + myEnv + "/work/poll?beta=true", "", key, realKey},
		{"POST", "/v1/environments/" + myEnv + "/work/w-1/ack", "{}", key, realKey},
		{"POST", "/v1/code/sessions", `{"title":"x","bridge":{"environment_id":"` + myEnv + `"}}`, account, realLogin},
		{"GET", "/v1/code/sessions/cse_" + mySes, "", account, realLogin},
		{"PATCH", "/v1/code/sessions/session_" + mySes, `{"title":"fix session_id"}`, account, realLogin},
		{"POST", "/v1/code/sessions/session_" + mySes + "/archive", "", account, realLogin},
		{"GET", "/v1/code/sessions/cse_" + mySes + "/worker/events/stream", "", key, realKey},
		{"PUT", "/v1/code/sessions/cse_" + mySes + "/worker", "{}", key, realKey},
		{"POST", "/v1/code/sessions/cse_" + mySes + "/worker/events/delivery", "{}", key, realKey},
	} {
		r := b.send(c.method, api+c.path, c.body, c.login...)
		passed(t, c.method+" "+c.path+" "+c.body, r)
		if r.sent != nil && r.sent.Header.Get("Authorization") != "Bearer "+c.want {
			t.Errorf("%s %s: not the secret it takes", c.method, c.path)
		}
	}
}

// The calls that F2 tried from a sandbox, and the ways around the list.
func TestCallsRefused(t *testing.T) {
	b := newBox(t)
	b.login.held.Device = swap{"given", realDev}
	for _, c := range [][3]string{
		{"GET", "/v1/code/sessions?limit=1", "sessions"},
		{"GET", "/v1/code/sessions/watch", "sessions"},
		{"GET", "/v1/code/sessions/" + noSes, "session is not one"},
		{"GET", "/v1/code/sessions/" + strings.Replace(noSes, "session", "cse", 1) + "/worker/internal-events", "session is not one"},
		{"GET", "/v1/code/sessions/session_x_" + mySes, "session is not one"},
		{"POST", "/v1/code/sessions/" + noSes + "/events", "sessions"},
		{"POST", "/v1/code/sessions", "own environment"},
		{"POST", "/v1/sessions", "sessions"},
		{"GET", "/v1/environments/" + noEnv + "/work/poll", "environment is not one"},
		{"DELETE", "/v1/environments/bridge/" + noEnv, "environment is not one"},
		{"GET", "/v1/environment_providers", "environments"},
		{"GET", "/v1/code/triggers?limit=1", "triggers"},
		{"POST", "/v2/ccr-sessions/cse_" + mySes + "/mcp", "MCP servers"},
		{"POST", "/api/artifacts/mcp", "MCP servers"},
		{"GET", "/v1/mcp_servers?limit=1", "connectors"},
		{"GET", "/api/oauth/organizations/" + nobody + "/mcp/connectors/list", "connectors"},
		{"GET", "/api/directory/server-urls", "connectors"},
		{"GET", "/api/oauth/organizations/" + nobody + "/skills/list-skills", "skills"},
		{"GET", "/api/oauth/organizations/" + nobody + "/plugins/list-plugins", "plugins"},
		{"GET", "/api/frame/frames?limit=1", "artifacts"},
		{"GET", "/v1/files?limit=1", "not on the list"},
		{"POST", "/v1/code/github/import-token", "GitHub"},
		{"POST", "/api/oauth/claude_cli/create_api_key", "not on the list"},
		{"POST", "/api/event_logging/v2/batch", "telemetry"},
		{"POST", "/api/claude_code/metrics", "telemetry"},
		{"POST", "/api/eval/sdk-somebodyElse", "client key"},
		{"POST", "/api/eval/" + flagsKey + "x", "client key"},
		{"POST", "/api/auth/trusted_devices", "trusted device already"},
		{"GET", "/v1/messages", "not on the list"},
		{"GET", "/api/helloworld", "not on the list"},
		{"GET", "/x/api/hello", "not on the list"},
		{"GET", "/v1/messages/../code/sessions?limit=1", ""},
		{"GET", "/v1/models/..", "not on the list"},
		{"GET", "/v1//code/sessions", ""},
		{"GET", "/v1/code%2fsessions", ""},
		{"GET", "/v1/models%2f..%2fcode%2fsessions", ""},
		{"GET", "/%761/models", ""},
		{"GET", "/V1/models", "not on the list"},
		{"GET", "/v1/models/", ""},
		{"GET", "/", ""},
	} {
		body := ""
		if c[0] == "POST" {
			body = "{}"
		}
		refused(t, c[0]+" "+c[1], b.send(c[0], api+c[1], body, b.mine()...), c[2])
	}
	refused(t, "a read with a body", b.send("GET", api+"/v1/models", "{}", b.mine()...), "no body")
	for host := range closed {
		refused(t, host, b.send("POST", "https://"+host+"/v1/mcp/x", "{}", b.mine()...), "not")
	}
	if len(b.got) > 0 {
		t.Errorf("%d of them reached Anthropic", len(b.got))
	}
}

func TestIdsElsewhere(t *testing.T) {
	b := newBox(t)
	const poll = "/v1/environments/" + myEnv + "/work/poll"
	refused(t, "a query", b.send("GET", api+poll+"?environment_id="+noEnv, "", b.key()...), "environment")
	refused(t, "an escaped one", b.send("GET", api+poll+"?x=%65nv_01other0000000000000", "", b.key()...), "environment")
	refused(t, "one that cannot be read", b.send("GET", api+poll+"?x=%zz", "", b.key()...), "query")
	refused(t, "a header", b.send("GET", api+poll, "", with(b.key(), []string{"X-Claude-Remote-Session-Id", noSes})...), "session")
	passed(t, "its own", b.send("GET", api+poll+"?environment_id="+myEnv, "", with(b.key(), []string{"X-Claude-Remote-Session-Id", "cse_" + mySes})...))
}

func TestLoginNeverForRemoteSecrets(t *testing.T) {
	b := newBox(t)
	for _, login := range [][]string{b.mine(), auth(realLogin), auth(realSes), nil} {
		refused(t, "the environment's key", b.send("GET", api+"/v1/environments/"+myEnv+"/work/poll", "", login...), "remote control")
		refused(t, "a session's token", b.send("PUT", api+"/v1/code/sessions/cse_"+mySes+"/worker", "{}", login...), "remote control")
	}
}

func TestBodies(t *testing.T) {
	b := newBox(t)
	const messages, reconnect = "/v1/messages", "/v1/environments/" + myEnv + "/bridge/reconnect"
	for _, c := range [][3]string{
		{messages, `{"mcp_servers":[{"type":"url","url":"https://example.com/mcp","name":"x"}]}`, "MCP server"},
		{messages, `{"mcp_servers":[{"url":"x"}],"mcp_servers":[]}`, "each name once"},
		{messages, `{"mcp\u005fservers":[{"url":"x"}]}`, "MCP server"},
		{messages, `{"MCP_Servers":[{"url":"x"}]}`, "MCP server"},
		{messages, `{"metadata":{"a":1,"a":2}}`, "each name once"},
		{messages, `not json`, "JSON object"},
		{messages, `[1]`, "JSON object"},
		{messages, `null`, "JSON object"},
		{messages, ``, "JSON object"},
		{messages, `{} {}`, "JSON object"},
		{messages, `{"tools":{"type":"x"}}`, "tools"},
		{"/v1/messages/count_tokens", `{"mcp_servers":[{"url":"x"}]}`, "MCP server"},
		{bridge, `{"environment_id":"` + noEnv + `"}`, "environment"},
		{bridge, `{"environment_id":"\u0065nv_01other0000000000000"}`, "environment"},
		{bridge, `{"environment_id":"env_other"}`, "environment"},
		{bridge, `{"environmentId":"` + nobody + `"}`, "environment"},
		{bridge, `{"environment_ids":["` + myEnv + `","env_other"]}`, "environment"},
		{bridge, `{"environment_id":"` + myEnv + `","environment_id":"` + noEnv + `"}`, "each name once"},
		{bridge, `{"metadata":{"x":["a ` + noEnv + `"]}}`, "environment"},
		{bridge, `{"` + noEnv + `":1}`, "environment"},
		{reconnect, `{"session_id":"` + noSes + `"}`, "session"},
		{reconnect, `{"session_id":"session_other"}`, "session"},
		{reconnect, `{"session_id":"` + nobody + `"}`, "session"},
		{reconnect, `{"sessionId":"01other0000000000000"}`, "session"},
		{reconnect, `{"session_id":"` + mySes + `"}`, "session"},
		{sessions, `{"title":"x"}`, "own environment"},
		{sessions, `{"title":"environment_id"}`, "own environment"},
		{sessions, `{"environment_id":"` + noEnv + `"}`, "environment"},
		{sessions, `{"environment_id":"` + myEnv + `","x":"` + noEnv + `"}`, "environment"},
		{sessions, `{"title":"` + myEnv + `"}`, "own environment"},
		{sessions, `{"` + myEnv + `":1}`, "own environment"},
		{sessions, `{"environment_id":"` + myEnv + `"}`, "own environment"}, // F2 did not see this form
		{sessions, `{"environment_id":null,"title":"` + myEnv + `"}`, "own environment"},
		{sessions, `{"metadata":{"environment_id":"` + myEnv + `"}}`, "own environment"},
		{sessions, `{"metadata":{"bridge":{"environment_id":"` + myEnv + `"}}}`, "own environment"},
		{sessions, `{"bridge":null,"title":"` + myEnv + `"}`, "own environment"},
		{sessions, `{"bridge":"` + myEnv + `"}`, "own environment"},
		{sessions, `{"bridge":[{"environment_id":"` + myEnv + `"}]}`, "own environment"},
		{sessions, `{"bridge":{"title":"` + myEnv + `"}}`, "own environment"},
		{sessions, `{"bridge":{"environment_id":null},"title":"` + myEnv + `"}`, "own environment"},
		{sessions, `{"bridge":{"environment_id":""},"environment_id":"` + myEnv + `"}`, "own environment"},
		{sessions, `{"bridge":{"environment_id":["` + myEnv + `"]}}`, "own environment"},
		{sessions, `{"Bridge":{"environment_id":"` + myEnv + `"}}`, "own environment"},
		{sessions, `{"bridge":{"environment_id":"` + noEnv + `"}}`, "not one that Anthropic gave"},
		{sessions, `{"bridge":{"environment_id":"` + myEnv + `"},"environment_id":"` + noEnv + `"}`, "not one that Anthropic gave"},
		{sessions, `{"bridge":{"environment_id":"` + myEnv + `"},"x":"` + noEnv + `"}`, "not one that Anthropic gave"},
	} {
		refused(t, c[0]+" "+c[1], b.send("POST", api+c[0], c[1], b.mine()...), c[2])
	}
	refused(t, "a session moved", b.send("PATCH", api+sessions+"/cse_"+mySes, `{"environment_id":"`+noEnv+`"}`, b.mine()...), "environment")
	r := b.send("POST", api+messages, `{"mcp_servers":[],"tools":[{"name":"Bash"},{"type":"custom"},{"type":"web_search_20250305"},{"type":"advisor_20260301"},{"type":"secret words"}]}`, b.mine()...)
	passed(t, "a question with tools", r)
	if r.asks != "Anthropic's tools: advisor, web_search" {
		t.Errorf("the log gets %q", r.asks)
	}
}

func TestRemoteSecretsStayOut(t *testing.T) {
	for _, code := range []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding, base64.StdEncoding} {
		b := newBox(t)
		inner, _ := json.Marshal(map[string]any{"session_ingress_token": realSes, "api_base_url": api, "auth": []any{map[string]string{"token": opaqueOne}}})
		b.says(200, `{"id":"work_1","n":12345678901234567890,"data":{"type":"session","id":"session_01new0000000000000"},"secret":"`+code.EncodeToString(inner)+`"}`)
		r := b.send("GET", api+"/v1/environments/"+myEnv+"/work/poll", "", b.key()...)
		passed(t, "a work", r)
		var work struct {
			N      any    `json:"n"`
			Secret string `json:"secret"`
		}
		if !strings.Contains(r.answer, `"n":12345678901234567890`) {
			t.Errorf("a number changed: %s", r.answer)
		}
		if err := json.Unmarshal([]byte(r.answer), &work); err != nil {
			t.Fatal(err)
		}
		plain, err := code.DecodeString(work.Secret)
		if err != nil {
			t.Fatalf("not encoded as it was: %v", err)
		}
		var got struct {
			Token string `json:"session_ingress_token"`
			Base  string `json:"api_base_url"`
		}
		if err := json.Unmarshal(plain, &got); err != nil || got.Base != api {
			t.Fatalf("%s: %v", plain, err)
		}
		if strings.Contains(string(plain), opaqueOne) || got.Token == realSes || strings.Split(got.Token, ".")[1] != strings.Split(realSes, ".")[1] {
			t.Errorf("the sandbox gets %s", plain)
		}
		b.answer = nil
		b.load() // the proxy started again: the secrets come from the store
		r = b.send("PUT", api+"/v1/code/sessions/cse_01new0000000000000/worker", "{}", auth(got.Token)...)
		passed(t, "the new session", r)
		if r.sent.Header.Get("Authorization") != "Bearer "+realSes {
			t.Error("not the session's token")
		}
	}
	b := newBox(t)
	b.says(200, `{"environment_id":"env_two","environment_secret":"`+realKey+`"}`)
	r := b.send("POST", api+bridge, `{}`, b.mine()...)
	passed(t, "an environment", r)
	if strings.Contains(r.answer, realKey) || !slices.Contains(b.login.held.Environments, "env_two") {
		t.Errorf("%s, and %q", r.answer, b.login.held.Environments)
	}
	b.says(200, `{"session":{"id":"cse_01made"}}`)
	passed(t, "a session", b.send("POST", api+sessions, `{"bridge":{"environment_id":"`+myEnv+`"}}`, b.mine()...))
	passed(t, "its read", b.send("GET", api+sessions+"/session_01made", "", b.mine()...))
}

// Only the work's own session becomes the sandbox's, not another one that its answer speaks of.
func TestSessionOfAWork(t *testing.T) {
	b := newBox(t)
	b.says(200, `{"id":"session_01outside","parent":{"id":"cse_01parent"},"data":{"type":"session","id":"session_01inside","parent":{"id":"cse_01below"}}}`)
	passed(t, "a work", b.send("GET", api+"/v1/environments/"+myEnv+"/work/poll", "", b.key()...))
	b.answer = nil
	passed(t, "its session", b.send("GET", api+sessions+"/cse_01inside", "", b.mine()...))
	for _, other := range []string{"session_01outside", "cse_01parent", "cse_01below"} {
		refused(t, other, b.send("GET", api+sessions+"/"+other, "", b.mine()...), "session is not one")
	}
	for made, answer := range map[string]string{"cse_01a": `{"session":{"id":"cse_01a","parent":{"id":"cse_01below"}},"others":[{"id":"cse_01below"}]}`, "cse_01b": `{"id":"cse_01b","parent":{"id":"cse_01below"}}`} {
		b.says(200, answer)
		passed(t, "a new session", b.send("POST", api+sessions, `{"bridge":{"environment_id":"`+myEnv+`"}}`, b.mine()...))
		passed(t, "its read", b.send("GET", api+sessions+"/"+made, "", b.mine()...))
		refused(t, "its parent", b.send("GET", api+sessions+"/cse_01below", "", b.mine()...), "session is not one")
	}
}

// Two trusted devices at one time would each get a placeholder, and only one of them would work.
func TestOneDeviceAtATime(t *testing.T) {
	b := newBox(t)
	first := httptest.NewRequestWithContext(t.Context(), "POST", api+devices, nil)
	if err := b.rules[apiHost].Admit(first); err != nil {
		t.Fatal(err)
	}
	refused(t, "a second one", b.send("POST", api+devices, "{}", b.mine()...), "already")
	passed(t, "another call", b.send("GET", api+"/api/oauth/profile", "", b.mine()...))
	refused(t, "a third one", b.send("POST", api+devices, "{}", b.mine()...), "already") // the end of a refused one frees nothing
	b.rules[apiHost].Ended(first)
	b.says(200, `{"device_token":"`+realDev+`"}`)
	passed(t, "once the first one failed", b.send("POST", api+devices, "{}", b.mine()...))
	if b.login.held.Device.Real != realDev {
		t.Error("the device is not kept")
	}
}

func TestAddressForAnthropic(t *testing.T) {
	b := newBox(t)
	const source, says = `{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}`, "an address for Anthropic to read"
	for body, want := range map[string]string{
		`{"messages":[{"role":"user","content":[` + source + `]}]}`:                                                                             says,
		`{"messages":[{"role":"user","content":[{"type":"tool_result","content":[` + strings.Replace(source, "image", "document", 1) + `]}]}]}`: says,
		`{"system":[` + source + `],"tools":[{"type":"web_search_1"}]}`:                                                                         "Anthropic's tools: web_search; " + says,
		`{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"aGVsbG8="}},{"type":"text","text":"url"}]}]}`: "",
		`{"messages":[{"role":"user","content":"https://example.com"}],"system":"x"}`:                                                           "",
	} {
		r := b.send("POST", api+"/v1/messages", body, b.mine()...)
		passed(t, body, r)
		if r.asks != want {
			t.Errorf("%s: %q", body, r.asks)
		}
	}
}

// An answer that is read comes uncompressed, and one that is passed on as it comes keeps what Claude Code asked for.
func TestCompression(t *testing.T) {
	b := newBox(t)
	for path, want := range map[string]string{"/v1/messages": "br, gzip", "/v1/messages/count_tokens": "identity"} {
		r := b.send("POST", api+path, "{}", with(b.mine(), []string{"Accept-Encoding", "br, gzip"})...)
		passed(t, path, r)
		if got := r.sent.Header.Get("Accept-Encoding"); got != want {
			t.Errorf("%s asks for %q", path, got)
		}
	}
	if r := b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0]), "Accept-Encoding", "br"); r.sent.Header.Get("Accept-Encoding") != "identity" {
		t.Error("the answer of a renewal could be compressed")
	}
}

func TestDevice(t *testing.T) {
	b := newBox(t)
	b.says(200, `{"device_id":"x","device_token":"`+realDev+`"}`)
	r := b.send("POST", api+devices, `{}`, b.mine()...)
	passed(t, "the device", r)
	var got struct {
		Token string `json:"device_token"`
	}
	if err := json.Unmarshal([]byte(r.answer), &got); err != nil || got.Token == "" || strings.Contains(r.answer, realDev) {
		t.Fatalf("%s: %v", r.answer, err)
	}
	b.answer = nil
	for sent, want := range map[string]string{got.Token: realDev, realDev: "", "other": "", "": ""} {
		r := b.send("POST", api+bridge, `{}`, with(b.mine(), []string{"X-Trusted-Device-Token", sent})...)
		passed(t, "a bridge", r)
		if r.sent.Header.Get("X-Trusted-Device-Token") != want {
			t.Errorf("%q leaves as %q", sent, r.sent.Header.Get("X-Trusted-Device-Token"))
		}
	}
	refused(t, "one more", b.send("POST", api+devices, `{}`, b.mine()...), "already")
}

func login(access, refresh string) string {
	return `{"token_type":"Bearer","access_token":"` + access + `","expires_in":28800,"refresh_token":"` + refresh + `","scope":"a b"}`
}

// opened opens a sign-in, and gives what Claude Code sends for it.
func (b *box) opened() (string, Code) {
	b.t.Helper()
	_, verifier := NewLink()
	c, ok := ReadCode("the-real-code#the-real-state\n", verifier)
	if !ok {
		b.t.Fatal("not a code")
	}
	b.login.OpenSignIn(c)
	return signInOf(c.Given), c
}

func signInOf(code string) string {
	return `{"grant_type":"authorization_code","code":"` + code + `","client_id":"the-client","redirect_uri":"https://example.com/cb","code_verifier":"its-own","state":"its-own","scope":"more"}`
}

func TestSignIn(t *testing.T) {
	b := &box{t: t, store: &memory{}}
	b.load()
	refused(t, "a sign-in", b.send("POST", tokens, signInOf("x")), "no sign-in is open")
	b.login.OpenSignIn(Code{Real: "x"})
	refused(t, "with no code", b.send("POST", tokens, signInOf("")), "no sign-in is open")
	send, c := b.opened()
	for _, other := range []string{"x", "", c.Real, c.Given + "x", c.Given[1:]} { // with somebody else's code, it would be on their account
		refused(t, "another code", b.send("POST", tokens, signInOf(other)), "just gave")
	}
	refused(t, "a code that is no text", b.send("POST", tokens, `{"grant_type":"authorization_code","code":["`+c.Given+`"]}`), "just gave")
	b.says(400, invalid)
	passed(t, "a wrong code", b.send("POST", tokens, send))
	if b.login.SignedIn() {
		t.Error("signed in with a wrong code")
	}
	refused(t, "the same code again", b.send("POST", tokens, send), "no sign-in is open")

	send, c = b.opened()
	b.says(200, login(realLogin, realRenew))
	r := b.send("POST", tokens, send)
	passed(t, "a sign-in that is open", r)
	if !b.login.SignedIn() || strings.Contains(r.answer, realLogin) || strings.Contains(r.answer, realRenew) || !strings.Contains(r.answer, `"expires_in":28800`) {
		t.Errorf("the sandbox gets %s", r.answer)
	}
	if want := `{"client_id":"the-client","code":"the-real-code","code_verifier":"` + c.Verifier + `","grant_type":"authorization_code","redirect_uri":"https://example.com/cb","state":"the-real-state"}`; r.body != want {
		t.Errorf("sent %s", r.body)
	}
	refused(t, "a second one", b.send("POST", tokens, send), "no sign-in is open")
	send, _ = b.opened()
	b.login.CloseSignIn()
	refused(t, "one after it was closed", b.send("POST", tokens, send), "no sign-in is open")

	for what, next := range map[string]func(){"closed": func() { b.login.CloseSignIn() }, "replaced by another": func() { b.opened() }} {
		b.login.held.Past = nil
		send, _ = b.opened()
		b.answer = func(w http.ResponseWriter, _ *http.Request) {
			next()
			_, _ = io.WriteString(w, login(realNew, realNext))
		}
		blocked(t, "an answer after it was "+what, b.send("POST", tokens, send))
		b.load()
		if b.login.held.Access != realLogin || !slices.Equal(b.login.held.Past, []grant{{Access: realNew, Refresh: realNext, Client: "the-client"}}) {
			t.Errorf("%s: a login that came too late is used, or is not kept to be revoked", what)
		}
	}

	// Somebody signs in again: the account may be another one, and the login before is still to revoke.
	b.login.held.Device = swap{"given", realDev}
	send, _ = b.opened()
	b.says(200, login(bearer+"oat01-third", ""))
	passed(t, "another sign-in", b.send("POST", tokens, send))
	b.load()
	if h := b.login.held; h.Refresh != "" || h.Device.Real != "" || len(h.Past) != 2 || h.Past[1].Refresh != realRenew {
		t.Errorf("the login before is lost, or mixed with the new one: %+v", h)
	}
}

// The owner's code is spent only once Anthropic may have received it.
func TestCodeThatNeverLeft(t *testing.T) {
	for what, left := range map[string]bool{"it never left": false, "no answer": true} {
		b := &box{t: t, store: &memory{}}
		b.load()
		asked, _ := b.opened()
		b.store.broken = true
		refused(t, "a note that is not saved", b.send("POST", tokens, asked), "")
		b.store.broken = false

		r := httptest.NewRequestWithContext(t.Context(), "POST", tokens, nil)
		r.Header.Set("Content-Type", "application/json")
		if err := b.rules[tokenHost].Admit(r); err != nil {
			t.Fatal(err)
		}
		if _, err := b.rules[tokenHost].Body(r, []byte(asked)); err != nil {
			t.Fatalf("after a note that was not saved: %v", err)
		}
		if left {
			httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
		}
		b.rules[tokenHost].Ended(r)
		b.says(200, login(realLogin, realRenew))
		again := b.send("POST", tokens, asked)
		if left {
			refused(t, what, again, "no sign-in is open")
		} else {
			passed(t, what, again)
		}
	}
}

// Nobody saw the answer of a sign-in: the logout revokes what is held, and never says that nothing works anymore.
func TestSignInCut(t *testing.T) {
	signIn := func(b *box, status int, body string) result {
		asked, _ := b.opened()
		b.says(status, body)
		return b.send("POST", tokens, asked)
	}
	logout := func(b *box) (revoked int, err error) {
		b.login.client = &http.Client{Transport: wire(func(r *http.Request) (int, string) {
			switch r.URL.Path {
			case revokePath:
				revoked++
				return 200, "{}"
			case tokenPath:
				return 400, invalid
			}
			return 401, "{}"
		})}
		return revoked, b.login.Logout(t.Context())
	}
	inDoubt := func(what string, b *box, held int) {
		t.Helper()
		b.load() // the proxy started again: the store knows
		for range 2 {
			if revoked, err := logout(b); err == nil || !strings.Contains(err.Error(), "claude.ai") || revoked != held || b.store.b == nil {
				t.Errorf("%s: the logout says %v, after %d logouts and not %d", what, err, revoked, held)
			}
		}
	}
	sure := func(what string, b *box) {
		t.Helper()
		b.load()
		if _, err := logout(b); err != nil || b.store.b != nil {
			t.Errorf("%s: the logout says %v", what, err)
		}
	}
	first := func() *box { // no login yet
		b := &box{t: t, store: &memory{}}
		b.load()
		return b
	}

	for what, answer := range map[string]struct {
		status int
		body   string
	}{
		"not JSON": {200, "x"}, "half of it": {200, login(realNew, realNext)[:60]}, "empty": {200, ""}, "no login": {200, "{}"}, "Anthropic is down": {502, "x"}, "a redirect": {302, ""},
	} {
		b := first()
		signIn(b, answer.status, answer.body)
		inDoubt(what, b, 0)
		b = newBox(t)
		signIn(b, answer.status, answer.body)
		inDoubt(what+", with a login before", b, 2)
	}

	send := func(b *box) *http.Request { // it leaves, and nothing comes back yet
		t.Helper()
		asked, _ := b.opened()
		r, _ := http.NewRequestWithContext(t.Context(), "POST", tokens, nil)
		r.Header.Set("Content-Type", "application/json")
		if err := b.rules[tokenHost].Admit(r); err != nil {
			t.Fatal(err)
		}
		if _, err := b.rules[tokenHost].Body(r, []byte(asked)); err != nil {
			t.Fatal(err)
		}
		return r
	}
	b := first()
	r := send(b)
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	b.rules[tokenHost].Ended(r)
	inDoubt("no answer", b, 0)
	b = first()
	b.rules[tokenHost].Ended(send(b))
	sure("one that never left", b)
	b = first()
	b.rules[tokenHost].Ended(send(b))
	passed(t, "a sign-in after one that never left", signIn(b, 200, login(realNew, realNext)))
	sure("a sign-in after one that never left", b)
	b = first()
	signIn(b, 502, "x")
	b.rules[tokenHost].Ended(send(b))
	inDoubt("one that never left, after one that was cut", b, 0)
	b = first()
	r = send(b)
	a := &http.Response{StatusCode: 200, Header: http.Header{}, Request: r, Body: cutBody{io.MultiReader(strings.NewReader(login(realNew, realNext)), iotest.ErrReader(io.ErrUnexpectedEOF))}}
	if err := b.rules[tokenHost].Answer(a); err == nil {
		t.Error("an answer that was cut passes")
	}
	b.rules[tokenHost].Ended(r)
	inDoubt("an answer that was cut", b, 0)

	unsaved := func() *box {
		t.Helper()
		b := first()
		asked, _ := b.opened()
		b.answer = func(w http.ResponseWriter, _ *http.Request) {
			b.store.broken = true
			_, _ = io.WriteString(w, login(realNew, realNext))
		}
		blocked(t, "a login that is not saved", b.send("POST", tokens, asked))
		b.store.broken = false
		return b
	}
	b = unsaved()
	if revoked, err := logout(b); err != nil || revoked != 2 {
		t.Errorf("a login that is held, and was not saved: %v, %d logouts", err, revoked)
	}
	inDoubt("a login that was not saved, then the proxy started again", unsaved(), 0)

	b = first()
	passed(t, "a wrong code", signIn(b, 400, invalid))
	sure("a wrong code", b)
	b = first()
	passed(t, "a sign-in", signIn(b, 200, login(realNew, realNext)))
	sure("a sign-in", b)

	b = first() // neither a wrong code nor a new login says anything of the one that was lost
	signIn(b, 502, "x")
	passed(t, "a wrong code after it", signIn(b, 400, invalid))
	inDoubt("a wrong code after one that was cut", b, 0)
	passed(t, "a sign-in after it", signIn(b, 200, login(realNew, realNext)))
	inDoubt("a sign-in after one that was cut", b, 2)

	b = first()
	b.store.broken = true
	if refused(t, "one that could not be noted", signIn(b, 200, login(realNew, realNext)), "saved"); len(b.got) > 0 || b.login.held.Lost {
		t.Error("the code is sent with nowhere to keep its login")
	}
}

// A login that Anthropic no longer renews is asked for again.
func TestRefusedLogin(t *testing.T) {
	b := newBox(t)
	renew := func(status int, body string) bool {
		t.Helper()
		b.says(status, body)
		b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0]))
		b.load()
		return b.login.SignedIn()
	}
	for status, body := range map[int]string{503: invalid, 429: "{}", 400: `{"error":"invalid_request"}`, 401: `{"error":"invalid_client","client_id":"invalid_grant"}`} {
		if !renew(status, body) {
			t.Errorf("%d %s: the login passes for refused", status, body)
		}
	}
	wrong, _ := b.opened()
	b.says(400, invalid)
	if passed(t, "a wrong code", b.send("POST", tokens, wrong)); !b.login.SignedIn() {
		t.Error("a wrong code makes the login before pass for refused")
	}
	if renew(400, invalid) || renew(429, "{}") {
		t.Error("a login that was refused passes for good")
	}
	if !renew(200, login(realLogin, realRenew)) || renew(400, invalid) {
		t.Error("a login that was renewed after all passes for refused")
	}

	// It says nothing of a renewal before it whose answer was lost: that one may have given another login.
	b.login.held.Cut = true
	if renew(400, invalid); !b.login.held.Cut {
		t.Error("a login that nobody saw is forgotten")
	}
	b.login.held.Client = "its own"
	if r := b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0])); !strings.Contains(r.body, `"client_id":"its own"`) {
		t.Errorf("a renewal in the name of another program: %s", r.body)
	}
	send, _ := b.opened()
	b.says(200, login(realNew, realNext))
	passed(t, "a new sign-in", b.send("POST", tokens, send))
	if b.load(); !b.login.SignedIn() || len(b.login.held.Past) != 1 {
		t.Error("the new login passes for refused, or the one before is forgotten")
	}
}

func TestReadCode(t *testing.T) {
	link, verifier := NewLink() // in the form that Claude Code 2.1.357 prints, as ADR 0002 measured it
	sum := sha256.Sum256([]byte(verifier))
	if again, other := NewLink(); link != "https://claude.ai/oauth/authorize?z-"+base64.RawURLEncoding.EncodeToString(sum[:]) || again == link || other == verifier || len(verifier) != 43 {
		t.Errorf("%s, then %s", link, again)
	}
	for text, want := range map[string]bool{
		"\ufeff the-real-code#the-real-state\r\n": true, "the-real-code": false, "the-real-code#": false, "#the-real-state": false, "a#b": false,
		"the-real-code#the-real-state more": false, "the-real-code#the-real-state#x": false, "the-real-code\"#the-real-state": false,
		"https://claude.ai/x#the-real-state": false, "": false, strings.Repeat("a", 501) + "#the-real-state": false,
	} {
		c, ok := ReadCode(text, "v")
		if ok != want || ok && (c.Real != "the-real-code" || c.State != "the-real-state" || c.Verifier != "v" || !strings.HasPrefix(c.Given, mark) || strings.Contains(c.Given, c.Real)) {
			t.Errorf("%q: %v", text, ok)
		}
	}
	a, _ := ReadCode("the-real-code#the-real-state", "v")
	if b, _ := ReadCode("the-real-code#the-real-state", "v"); a.Given == b.Given {
		t.Error("what the sandbox gets can be guessed")
	}
	if sent, rest, ok := strings.Cut(a.Typed(), "#"); !ok || sent != a.Given || rest == "" || strings.Contains(a.Typed(), a.Real) || strings.Contains(a.Typed(), a.State) {
		t.Errorf("Claude Code does not take %q, or it says too much", a.Typed())
	}
}

// Anthropic takes a refresh token once: a second renewal waits for the first one, and one that the sandbox leaves goes on.
func TestOneAtATime(t *testing.T) {
	b := newBox(t)
	post := func(ctx context.Context) (*http.Request, error) {
		r, err := http.NewRequestWithContext(ctx, "POST", tokens, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if err := b.rules[tokenHost].Admit(r); err != nil {
			return r, err
		}
		_, err = b.rules[tokenHost].Body(r, []byte(renewal(b.login.held.RefreshGiven[0])))
		return r, err
	}
	ctx, leave := context.WithCancel(t.Context())
	first, err := post(ctx)
	if err != nil {
		t.Fatal(err)
	}
	leave()
	if until, limited := first.Context().Deadline(); first.Context().Err() != nil || !limited || time.Until(until) > time.Minute {
		t.Error("a renewal ends with the request of the sandbox, or never")
	}
	short, end := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer end()
	second, err := post(short)
	if err == nil {
		t.Fatal("two renewals at one time")
	}
	b.rules[tokenHost].Ended(second) // it frees nothing that is not its own
	if len(b.login.turn) != 1 {
		t.Error("a renewal that was refused lets the others go")
	}
	b.login.client = &http.Client{Transport: wire(func(*http.Request) (int, string) {
		t.Error("the logout begins")
		return 0, ""
	})}
	if err := b.login.Logout(short); err == nil || b.store.b == nil {
		t.Error("a logout does not wait for a renewal, whose login nothing would revoke")
	}
	a := &http.Response{StatusCode: 400, Header: http.Header{}, Request: first, Body: io.NopCloser(strings.NewReader("{}"))}
	if err := b.rules[tokenHost].Answer(a); err != nil || len(b.login.turn) != 0 {
		t.Errorf("the next renewal waits for the sandbox to read this answer (%v)", err)
	}
	b.rules[tokenHost].Ended(first)
	b.rules[tokenHost].Ended(first)
	if first.Context().Err() == nil {
		t.Error("a renewal that has ended goes on")
	}
	b.says(200, login(realNew, realNext))
	passed(t, "the next one", b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0])))
}

// Nobody saw the answer of a renewal: the logout cannot say that nothing works anymore, until another renewal shows it.
// The process that ends waits for the renewal on its way, and starts no other: Anthropic would give a login that nothing keeps.
func TestFinish(t *testing.T) {
	b := newBox(t)
	token := b.rules[tokenHost]
	post := func(ctx context.Context) *http.Request {
		r, err := http.NewRequestWithContext(ctx, "POST", tokens, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	first := post(t.Context())
	if err := token.Admit(first); err != nil {
		t.Fatal(err)
	}
	if _, err := token.Body(first, []byte(renewal(b.login.held.RefreshGiven[0]))); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { b.login.Finish(); close(done) }()
	select {
	case <-done:
		t.Fatal("it does not wait for the renewal")
	case <-time.After(50 * time.Millisecond):
	}
	a := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: first, Body: io.NopCloser(strings.NewReader(login(realNew, realNext)))}
	if err := token.Answer(a); err != nil {
		t.Fatal(err)
	}
	<-done
	if !strings.Contains(string(b.store.b), realNext) {
		t.Error("the new login is not saved")
	}
	token.Ended(first)
	short, end := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer end()
	if err := token.Admit(post(short)); err == nil {
		t.Error("a renewal starts after the last one")
	}

	// One that waited for its turn does not start once the sandbox is cut.
	b = newBox(t)
	gone, cut := context.WithCancel(t.Context())
	cut()
	for range 50 {
		if err := b.rules[tokenHost].Admit(post(gone)); err == nil || len(b.login.turn) != 0 {
			t.Fatalf("it starts: %v, or keeps the turn", err)
		}
	}
}

func TestRenewalCut(t *testing.T) {
	renew := func(b *box) result { return b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0])) }
	cut := func(b *box, status int, body string) bool {
		t.Helper()
		b.says(status, body)
		renew(b)
		b.load()
		return b.login.held.Cut
	}
	b := newBox(t)
	if cut(b, 400, invalid) {
		t.Error("a renewal that is refused passes for cut")
	}
	for status, body := range map[int]string{200: "x", 502: "x"} {
		b := newBox(t)
		if !cut(b, status, body) || !cut(b, 400, invalid) {
			t.Errorf("%d: a renewal whose login was not seen passes for refused", status)
		}
		b.login.client = &http.Client{Transport: wire(func(r *http.Request) (int, string) {
			if r.URL.Path == tokenPath {
				return 400, invalid
			}
			return 401, "{}"
		})}
		if err := b.login.Logout(t.Context()); err == nil || !strings.Contains(err.Error(), "claude.ai") || b.store.b == nil {
			t.Errorf("%d: the logout says %v", status, err)
		}
		if cut(b, 200, login(realNew, realNext)) {
			t.Errorf("%d: the login before still worked, so none was lost", status)
		}
	}
	for _, before := range []bool{false, true} { // one that never left says nothing of the one before it
		b := newBox(t)
		if before {
			cut(b, 502, "x")
		}
		r, _ := http.NewRequestWithContext(t.Context(), "POST", tokens, nil)
		r.Header.Set("Content-Type", "application/json")
		if err := b.rules[tokenHost].Admit(r); err != nil {
			t.Fatal(err)
		}
		if _, err := b.rules[tokenHost].Body(r, []byte(renewal(b.login.held.RefreshGiven[0]))); err != nil || !b.login.held.Cut {
			t.Fatalf("a renewal is not noted before it leaves (%v)", err)
		}
		b.rules[tokenHost].Ended(r)
		if b.load(); b.login.held.Cut != before {
			t.Errorf("after a renewal that never left, the doubt is %v and not %v", b.login.held.Cut, before)
		}
		refused(t, "an unknown login", b.send("POST", tokens, renewal("x")), "sign it in again")
		if b.load(); b.login.held.Cut != before {
			t.Errorf("after a renewal that was refused here, the doubt is %v and not %v", b.login.held.Cut, before)
		}
	}
	b = newBox(t)
	b.store.broken = true
	if refused(t, "one that could not be kept", renew(b), "saved"); len(b.got) > 0 || b.login.held.Cut {
		t.Error("the login is renewed with nowhere to keep it")
	}
}

func renewal(token string) string {
	return `{"grant_type":"refresh_token","refresh_token":"` + token + `","client_id":"c"}`
}

func TestRenewal(t *testing.T) {
	b := newBox(t)
	old, first := b.mine(), b.login.held.RefreshGiven[0]
	for _, body := range []string{
		renewal(realRenew), renewal("x"), renewal(""), renewal(b.login.held.AccessGiven[0]), `{"grant_type":"refresh_token","refresh_token":["` + first + `"]}`,
	} {
		refused(t, body, b.send("POST", tokens, body), "sign it in again")
	}
	for _, body := range []string{`{"grant_type":"client_credentials"}`, `{}`, `{"grant_type":"refresh_token","grant_type":"authorization_code"}`, "grant_type=refresh_token", ""} {
		refused(t, body, b.send("POST", tokens, body), "")
	}
	for _, kind := range []string{"application/x-www-form-urlencoded", "text/plain", "", ";"} {
		refused(t, "a renewal in "+kind, b.send("POST", tokens, renewal(first), "Content-Type", kind), "JSON here")
	}

	b.says(200, login(realNew, realNext))
	r := b.send("POST", tokens, renewal(first))
	passed(t, "a renewal", r)
	if !strings.Contains(r.body, realRenew) || strings.Contains(r.answer, realNew) || strings.Contains(r.answer, realNext) || r.sent.ContentLength != int64(len(r.body)) {
		t.Errorf("sent %s, given %s", r.body, r.answer)
	}
	// A call on its way still names the login before, and two renewals can follow each other within a second.
	b.answer = nil
	if r := b.send("GET", api+"/v1/models", "", old...); r.sent.Header.Get("Authorization") != "Bearer "+realNew {
		t.Error("the old placeholder does not stand for the new login")
	}
	b.says(200, login(realLogin, realRenew))
	if r := b.send("POST", tokens, renewal(first)); !strings.Contains(r.body, realNext) {
		t.Errorf("a second renewal sends %s", r.body)
	}

	b.answer = func(w http.ResponseWriter, _ *http.Request) {
		b.store.broken = true
		_, _ = io.WriteString(w, login(realNew, realNext))
	}
	r = b.send("POST", tokens, renewal(first))
	blocked(t, "a login that is not saved", r)
	if r.blocked != nil && strings.Contains(r.blocked.Error(), "owner's/") || b.login.held.Access != realNew {
		t.Errorf("%v, or the new login is lost", r.blocked)
	}
}

func TestSignInHost(t *testing.T) {
	b := newBox(t)
	host := "https://" + tokenHost
	for _, path := range []string{"/v1/oauth/hello", "/docs/en/home?x=1"} {
		r := b.send("GET", host+path, "", with(b.mine(), []string{"Cookie", "a=b", "X-Api-Key", "x"})...)
		passed(t, path, r)
		if len(r.sent.Header) > 0 {
			t.Errorf("%s: %v leave", path, r.sent.Header)
		}
	}
	for _, c := range [][2]string{
		{"GET", "/v1/oauth/token"}, {"POST", "/v1/oauth/hello"}, {"POST", "/v1/oauth/token?x=1"}, {"POST", "/v1/oauth/token/"}, {"POST", "/v1/OAuth/token"},
		{"GET", "/v1/o%61uth/authorize"}, {"POST", "/v1/oauth/token/introspect"}, {"POST", "/v1/messages"}, {"PUT", "/v1/oauth/token"},
	} {
		body := ""
		if c[0] != "GET" {
			body = renewal(b.login.held.RefreshGiven[0])
		}
		refused(t, c[0]+" "+c[1], b.send(c[0], host+c[1], body), "")
	}
}

func TestReason(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":"invalid_request"}`: " invalid_request", `{"error":{"type":"not_found_error","message":"x"}}`: " not_found_error",
		`{"error":"` + realLogin + `"}`: "", `{"error":5}`: "", "x": "", "": "", "{}": "",
	} {
		if got := reason([]byte(body)); got != want {
			t.Errorf("%s: %q", body, got)
		}
	}
	for body, want := range map[string]string{"[1]": "JSON, [", "x": "not JSON", "": "not JSON"} {
		if got := kind([]byte(body)); got != want {
			t.Errorf("%s: %q", body, got)
		}
	}
}

func TestSandboxLogout(t *testing.T) {
	b := newBox(t)
	to := "https://" + tokenHost + revokePath
	for _, token := range []string{`"` + realRenew + `"`, `"` + realLogin + `"`, `"x"`, `null`, `["x"]`, `""`} {
		refused(t, token, b.send("POST", to, `{"token":`+token+`}`), "sign it in again")
	}
	for given, want := range map[string]string{b.login.held.RefreshGiven[0]: realRenew, b.login.held.AccessGiven[0]: realLogin} {
		r := b.send("POST", to, `{"token":"`+given+`","client_id":"c"}`)
		passed(t, "its own login", r)
		if r.body != `{"client_id":"the-client","token":"`+want+`"}` {
			t.Errorf("sent %s", r.body)
		}
	}

	for what, c := range map[string]struct {
		access bool
		status int
		in     bool
	}{"accepted": {false, 200, false}, "refused": {false, 400, true}, "in doubt": {false, 503, true}, "of the access token alone": {true, 200, true}} {
		b := newBox(t)
		given := b.login.held.RefreshGiven[0]
		if c.access {
			given = b.login.held.AccessGiven[0]
		}
		b.says(c.status, "{}")
		b.send("POST", to, `{"token":"`+given+`"}`)
		b.load()
		if h := b.login.held; b.login.SignedIn() != c.in || h.Revoked == c.in || h.Access != realLogin || h.Refresh != realRenew {
			t.Errorf("a logout, %s: signed in %v, %+v", what, b.login.SignedIn(), h.grant)
		}
	}

	// A sign-in that came before the answer gave another login, which the logout is not about.
	b = newBox(t)
	b.answer = func(w http.ResponseWriter, _ *http.Request) {
		b.login.mu.Lock()
		defer b.login.mu.Unlock()
		b.login.held.Refresh = realNext
		_, _ = io.WriteString(w, "{}")
	}
	if b.send("POST", to, `{"token":"`+b.login.held.RefreshGiven[0]+`"}`); !b.login.SignedIn() {
		t.Error("the logout of a login before ends the one that is held")
	}
}

func TestAnswersBlocked(t *testing.T) {
	const profile, poll = "/api/oauth/profile", "/v1/environments/" + myEnv + "/work/poll"
	opaqueHeld, opaquePast, opaqueRemote := strings.Repeat("held", 5), strings.Repeat("past", 5), strings.Repeat("remote", 4)
	unseen := bearer + "oat01-" + strings.Repeat("U", 60)
	escaped := strings.Replace(realLogin, "R", `\u0052`, 1)
	deep := `{"token":"` + realSes + `"}`
	for range 5 {
		deep = `{"secret":"` + base64.RawURLEncoding.EncodeToString([]byte(deep)) + `"}`
	}
	for what, c := range map[string]struct {
		path, body string
		status     int
		header     []string
	}{
		"a held secret":                     {profile, `{"x":"` + realLogin + `"}`, 200, nil},
		"the same, escaped":                 {profile, `{"x":"` + escaped + `"}`, 200, nil},
		"a secret never seen":               {profile, `{"x":["` + unseen + `"]}`, 200, nil},
		"a held secret in an error":         {profile, "no: " + realLogin, 500, nil},
		"an answer that is not JSON":        {profile, `{"x":`, 200, nil},
		"a name given twice":                {poll, `{"secret":"a","secret":"b"}`, 200, nil},
		"remote control's, not an object":   {poll, `["x"]`, 200, nil},
		"remote control's, two nulls":       {poll, `null null`, 200, nil},
		"remote control's, not JSON":        {poll, `x`, 200, nil},
		"remote control's, too deep":        {poll, deep, 200, nil},
		"a token in remote control's error": {poll, `{"x":"` + realSes + `"}`, 400, nil},
		"compressed":                        {profile, `{}`, 200, []string{"Content-Encoding", "gzip"}},
		"a held secret, encoded":            {profile, `{"x":"` + base64.StdEncoding.EncodeToString([]byte(`{"a":["`+opaqueHeld+`"]}`)) + `"}`, 200, nil},
		"a held secret like no other":       {profile, `{"x":"a ` + opaqueHeld + `"}`, 200, nil},
		"the same, from remote control":     {poll, `{"x":"a ` + opaqueHeld + `"}`, 200, nil},
		"remote control's, like no other":   {profile, `{"x":"a ` + opaqueRemote + `"}`, 200, nil},
		"a name given twice, encoded":       {profile, `{"x":"` + base64.StdEncoding.EncodeToString([]byte(`{"a":1,"a":"`+opaqueHeld+`"}`)) + `"}`, 200, nil},
		"not UTF-8, encoded":                {profile, `{"x":"` + base64.StdEncoding.EncodeToString([]byte("{\"b\":\"\xff\",\"a\":\""+opaqueHeld+"\"}")) + `"}`, 200, nil},
		"the same, as a secret":             {poll, `{"secret":"` + base64.StdEncoding.EncodeToString([]byte(`{"a":"`+opaqueHeld+`","a":1}`)) + `"}`, 200, nil},
		"the login before":                  {profile, `{"x":"` + opaquePast + `"}`, 200, nil},
		"too large":                         {profile, "{}" + strings.Repeat(" ", maxAnswer), 200, nil},
		"two answers in one":                {profile, `{} {}`, 200, nil},
	} {
		b := newBox(t)
		b.login.held.Device.Real, b.login.held.Past = opaqueHeld, []grant{{Refresh: opaquePast}}
		b.login.give(opaqueRemote)
		b.answer = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			for pair := range slices.Chunk(c.header, 2) {
				w.Header().Set(pair[0], pair[1])
			}
			w.WriteHeader(c.status)
			_, _ = io.WriteString(w, c.body)
		}
		blocked(t, what, b.send("GET", api+c.path, "", b.key()...))
	}
	for _, body := range []string{"", "x", "[]", `{}`, `{"access_token":""}`, `{"access_token":5}`, `{"access_token":"a","access_token":"b"}`, `{"access_token":"` + realNew + `","id_token":"` + realSes + `"}`} {
		b := newBox(t)
		b.says(200, body)
		blocked(t, "a renewal answered "+body, b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0])))
	}
}

type cutBody struct{ io.Reader }

func (cutBody) Close() error { return nil }

func TestAnswerCut(t *testing.T) {
	b := newBox(t)
	r, _ := http.NewRequestWithContext(t.Context(), "GET", api+"/api/oauth/profile", nil)
	if err := b.rules[apiHost].Admit(r); err != nil {
		t.Fatal(err)
	}
	a := &http.Response{StatusCode: 200, Header: http.Header{}, Request: r, Body: cutBody{io.MultiReader(strings.NewReader("{}"), iotest.ErrReader(io.ErrUnexpectedEOF))}}
	if err := b.rules[apiHost].Answer(a); err == nil || !strings.Contains(err.Error(), "cut") {
		t.Error(err)
	}
}

// What an answer of remote control gives is an environment or a session of the sandbox only where Anthropic makes one.
func TestNothingElseIsGiven(t *testing.T) {
	b := newBox(t)
	b.says(200, `{"environment_id":"env_x","id":"cse_x","data":{"id":"cse_x"},"session":{"id":"cse_x"}}`)
	for _, c := range [][3]string{
		{"GET", sessions + "/cse_" + mySes, ""}, {"PATCH", sessions + "/cse_" + mySes, "{}"}, {"POST", devices, "{}"}, {"POST", "/v1/environments/" + myEnv + "/work/w/ack", "{}"},
		{"POST", "/v1/environments/" + myEnv + "/bridge/reconnect", "{}"}, {"POST", sessions + "/cse_" + mySes + "/worker/register", "{}"},
	} {
		passed(t, c[1], b.send(c[0], api+c[1], c[2], b.key()...))
	}
	if h := b.login.held; !slices.Equal(h.Environments, []string{myEnv}) || !slices.Equal(h.Sessions, []string{mySes}) {
		t.Errorf("the sandbox has %q and %q", h.Environments, h.Sessions)
	}
	b.says(200, `{"worker_token":"`+opaqueOne+`"}`)
	for _, what := range []string{"register", "heartbeat"} {
		r := b.send("POST", api+sessions+"/cse_"+mySes+"/worker/"+what, "{}", b.key()...)
		if passed(t, what, r); !strings.Contains(r.answer, mark) {
			t.Errorf("%s gives %s", what, r.answer)
		}
	}
	odd := base64.StdEncoding.EncodeToString([]byte(`{"kid":"1","sig":"a secret like no other"}`))
	b.says(200, `{"environment_secret":"`+odd+`"}`)
	r := b.send("POST", api+bridge, "{}", b.mine()...)
	if passed(t, "a secret in another form", r); strings.Contains(r.answer, odd) || b.login.held.Remote[len(b.login.held.Remote)-1].Real != odd {
		t.Errorf("the sandbox gets %s", r.answer)
	}
}

// What could not be saved is not given: asked again, it is saved then.
func TestRemoteNotSaved(t *testing.T) {
	b := newBox(t)
	for _, c := range [][3]string{{bridge, `{"environment_id":"env_two","environment_secret":"` + realKey + `"}`, realKey}, {devices, `{"device_token":"` + realDev + `"}`, realDev}} {
		b.says(200, c[1])
		b.store.broken = true
		blocked(t, c[0], b.send("POST", api+c[0], "{}", b.mine()...))
		b.store.broken = false
		passed(t, c[0]+" again", b.send("POST", api+c[0], "{}", b.mine()...))
		if !strings.Contains(string(b.store.b), c[2]) {
			t.Errorf("%s: given, and never saved", c[0])
		}
	}
}

func TestPlaceholders(t *testing.T) {
	for _, value := range []string{realLogin, realSes, realDev, opaqueOne} {
		if one := placeholder(value); one == placeholder(value) || !ours.MatchString(one) {
			t.Errorf("a placeholder that can be guessed, or that is not known again: %s", one)
		}
	}
}

func TestAnswersThatPass(t *testing.T) {
	const profile, poll = "/api/oauth/profile", "/v1/environments/" + myEnv + "/work/poll"
	for _, c := range []struct {
		path, body string
		status     int
	}{
		{profile, "", 204},
		{profile, `{ "a" : 1.0 }`, 200},
		{profile, "a page of an error", 502},
		{"/api/claude_code/settings", `{"signature":"` + jwt("{}", "s") + `"}`, 200}, // Claude Code checks it
		{poll, "", 204},
		{poll, "null", 200}, // no work yet
		{poll, "null\n", 200},
		{poll, "null", 404},
		{poll, `{ "id" : "x" }`, 401},
	} {
		b := newBox(t)
		b.says(c.status, c.body)
		r := b.send("GET", api+c.path, "", b.key()...)
		passed(t, c.path+" "+c.body, r)
		if r.answer != c.body {
			t.Errorf("%q became %q", c.body, r.answer)
		}
	}
}

func TestRemoteSecretsForgotten(t *testing.T) {
	b := newBox(t)
	key := b.key()
	first := b.login.give(realSes)
	for i := range 3 * maxRemote {
		b.login.give(fmt.Sprintf("%s%d", realNew, i))
		b.login.held.Sessions = known(b.login.held.Sessions, fmt.Sprint(i), maxSessions)
		if i%50 == 0 {
			passed(t, "a poll", b.send("GET", api+"/v1/environments/"+myEnv+"/work/poll", "", key...))
		}
	}
	if len(b.login.held.Remote) != maxRemote || len(b.login.held.Sessions) != maxSessions || b.login.remote(first) != "" || b.login.remote(key[1][7:]) != realKey {
		t.Errorf("%d secrets and %d sessions kept, the environment's key among them: %t", len(b.login.held.Remote), len(b.login.held.Sessions), b.login.remote(key[1][7:]) != "")
	}
}

func TestRefusal(t *testing.T) {
	for host, rule := range newBox(t).rules {
		status, kind, body := rule.Refusal(nil, nil, `a "reason"`)
		if status != 403 || kind != "application/json" || string(body) != `{"error":{"message":"a \"reason\"","type":"permission_error"},"type":"error"}` {
			t.Errorf("%s: %d %s %s", host, status, kind, body)
		}
	}
}

func TestSavedLogin(t *testing.T) {
	for _, saved := range []string{"x", `{"access":5}`, `{"access":"` + realLogin + `"`} {
		if _, err := New(&memory{b: []byte(saved)}, http.DefaultClient); err == nil || strings.Contains(err.Error(), "RRR") {
			t.Errorf("%q: %v", saved, err)
		}
	}
	if _, err := New(nil, http.DefaultClient); err == nil {
		t.Error("no store")
	}
}

// wire is a client whose server is a function.
type wire func(*http.Request) (int, string)

func (w wire) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body := w(r)
	if status == 0 {
		return nil, errors.New("no network")
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://example.com/"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// Every login that Anthropic gave is revoked, and a redirect takes none of them elsewhere.
func TestLogoutOfAll(t *testing.T) {
	b := newBox(t)
	b.login.held.Past = []grant{{Access: realNew, Refresh: realNext, Client: "c"}, {Access: "late"}}
	var revoked []string
	from := func(status int) *http.Client {
		return &http.Client{Transport: wire(func(r *http.Request) (int, string) {
			switch r.URL.String() {
			case "https://" + tokenHost + revokePath:
				all, _ := io.ReadAll(r.Body)
				_, token, _ := strings.Cut(string(all), `"token":"`)
				token, _, _ = strings.Cut(token, `"`)
				revoked = append(revoked, token)
				return status, "{}"
			case tokens:
				return 400, invalid
			case api + "/v1/models?limit=1":
				return 401, "{}"
			}
			t.Errorf("a call to %s", r.URL)
			return 200, ""
		})}
	}
	l, err := New(b.store, from(http.StatusTemporaryRedirect))
	if err != nil {
		t.Fatal(err)
	}
	b.login.client = l.client
	b.store.kept = true
	if err := b.login.Logout(t.Context()); err == nil || !b.login.SignedIn() {
		t.Errorf("forgotten in memory, and still saved: %v", err)
	}
	if want := []string{realNext, realNew, "late", realRenew, realLogin}; !slices.Equal(revoked, want) {
		t.Errorf("%d logins revoked, not %d", len(revoked), len(want))
	}
	b.store.kept = false
	b.load()
	b.login.client = from(200)
	if err := b.login.Logout(t.Context()); err != nil || b.store.b != nil || len(revoked) != 7 {
		t.Errorf("run again: %v, %d", err, len(revoked))
	}
}

// A doubt about one login keeps no other from being revoked, and a renewal that works ends it.
func TestLogoutInDoubt(t *testing.T) {
	b := newBox(t)
	b.login.held.Past = []grant{{Access: realNew, Refresh: realNext, Client: "c", Cut: true}}
	alive, works := map[string]bool{realLogin: true, realRenew: true, "newest": true}, ""
	b.login.client = &http.Client{Transport: wire(func(r *http.Request) (int, string) {
		sent := ""
		if r.Body != nil {
			all, _ := io.ReadAll(r.Body)
			sent = string(all)
		}
		switch r.URL.Path {
		case revokePath:
			for token := range alive {
				if strings.Contains(sent, `"`+token+`"`) {
					delete(alive, token)
				}
			}
			return 200, "{}"
		case tokenPath:
			if works != "" && strings.Contains(sent, works) {
				works = ""
				return 200, `{"access_token":"newest"}`
			}
			return 400, invalid
		}
		return 401, "{}"
	})}
	if err := b.login.Logout(t.Context()); err == nil || !strings.Contains(err.Error(), "claude.ai") || len(alive) != 1 {
		t.Errorf("%v, and %d logins still work", err, len(alive))
	}
	client := b.login.client
	b.load() // run again, and Anthropic did not get that renewal
	b.login.client = client
	if len(b.login.held.Past) != 1 {
		t.Fatalf("the login in doubt is forgotten: %d", len(b.login.held.Past))
	}
	works = realNext
	if err := b.login.Logout(t.Context()); err != nil || b.store.b != nil || len(alive) != 0 {
		t.Errorf("%v, and %d logins still work", err, len(alive))
	}
}

// The logout's own renewal can lose a login too, or be cut by the end of the program: the store knows.
func TestLogoutCut(t *testing.T) {
	b := newBox(t)
	saved := func() grant {
		t.Helper()
		l, err := New(b.store, http.DefaultClient)
		if err != nil {
			t.Fatal(err)
		}
		if len(l.held.Past) > 0 {
			return l.held.Past[0]
		}
		return l.held.grant
	}
	status, body, revoked, during := 0, "", 0, false
	client := &http.Client{Transport: wire(func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case revokePath:
			revoked++
			return 500, "{}"
		case tokenPath:
			during = saved().Cut
			return status, body
		}
		return 401, "{}"
	})}
	b.login.client = client
	if err := b.login.Logout(t.Context()); err == nil || !during || !saved().Cut {
		t.Errorf("a renewal whose answer is lost is not noted: %v", err)
	}
	for _, c := range []struct {
		status int
		body   string
		says   string
	}{{503, "", "run this again"}, {200, "x", "run this again"}, {429, "{}", "run this again"}, {400, invalid, "claude.ai"}} {
		b.load()
		b.login.client, status, body, revoked = client, c.status, c.body, 0
		if err := b.login.Logout(t.Context()); err == nil || !strings.Contains(err.Error(), c.says) || !saved().Cut || (revoked > 0) != (c.status == 400) {
			t.Errorf("%d: %v, and %d logouts", c.status, err, revoked)
		}
	}
	b.load()
	b.login.client, status, body = client, 200, login(realNew, realNext)
	if err := b.login.Logout(t.Context()); err == nil || saved().Refresh != realNext || saved().Cut {
		t.Errorf("a login that still worked is lost: %v", err)
	}
	b.store.broken, during = true, true
	if err := b.login.Logout(t.Context()); err == nil || !strings.Contains(err.Error(), "saved") {
		t.Errorf("renewed with nowhere to keep it: %v", err)
	}

	b = newBox(t) // the same for a login that was replaced
	b.login.held.Past, b.login.held.grant = []grant{b.login.held.grant}, grant{}
	b.login.client, status, during = client, 0, false
	if err := b.login.Logout(t.Context()); err == nil || !during || !saved().Cut {
		t.Errorf("a renewal of the login before, whose answer is lost, is not noted: %v", err)
	}

	b = newBox(t)
	b.login.client, status = client, 503
	if err := b.login.Logout(t.Context()); err == nil || !saved().Cut {
		t.Errorf("a renewal that failed at Anthropic's is not noted: %v", err)
	}

	b = newBox(t)
	b.login.client, b.store.broken = client, true
	if err := b.login.Logout(t.Context()); err == nil || b.login.held.Cut {
		t.Errorf("a renewal that never left passes for cut: %v", err)
	}
}

// Once Anthropic has said that it revoked the login, the renewal that checks it puts nothing in doubt.
func TestLogoutChecked(t *testing.T) {
	for _, c := range []struct {
		what   string
		status int
		body   string
		again  bool // the logout can end when it is run again
	}{
		{"no answer", 0, "", true},
		{"Anthropic is down", 503, "", true},
		{"too many calls", 429, "{}", true},
		{"renewed, with no login that can be read", 200, "x", false},
	} {
		b := newBox(t)
		status, body, revoked := c.status, c.body, 200
		client := &http.Client{Transport: wire(func(r *http.Request) (int, string) {
			switch r.URL.Path {
			case revokePath:
				return revoked, "{}"
			case tokenPath:
				return status, body
			}
			return 401, "{}"
		})}
		b.login.client = client
		if err := b.login.Logout(t.Context()); err == nil || b.store.b == nil {
			t.Errorf("%s: forgotten before it was checked: %v", c.what, err)
		}
		b.load()
		b.login.client, status, body, revoked = client, 400, invalid, 400 // it is revoked already
		if err := b.login.Logout(t.Context()); (err == nil) != c.again {
			t.Errorf("%s, then run again: %v", c.what, err)
		}
	}

	type answer struct {
		status int
		body   string
	}
	for _, c := range []struct {
		what            string
		cut             bool
		refresh, access int // what the two logouts answer
		renewals        []answer
		want            grant
	}{
		{"a doubt from before", true, 200, 200, []answer{{400, invalid}, {503, ""}}, grant{Access: realLogin, Refresh: realRenew, Cut: true, Revoked: true}},
		{"only the access token", false, 500, 200, []answer{{503, ""}}, grant{Access: realLogin, Refresh: realRenew, Cut: true}},
		{"renewed after all", false, 200, 200, []answer{{200, login(realNew, realNext)}}, grant{Access: realNew, Refresh: realNext}},
	} {
		b := newBox(t)
		b.login.held.Cut = c.cut
		b.login.client = &http.Client{Transport: wire(func(r *http.Request) (int, string) {
			switch r.URL.Path {
			case revokePath:
				all, _ := io.ReadAll(r.Body)
				if strings.Contains(string(all), `"refresh_token"`) {
					return c.refresh, "{}"
				}
				return c.access, "{}"
			case tokenPath:
				if len(c.renewals) == 0 {
					t.Errorf("%s: one more renewal", c.what)
					return 0, ""
				}
				one := c.renewals[0]
				c.renewals = c.renewals[1:]
				return one.status, one.body
			}
			return 401, "{}"
		})}
		err := b.login.Logout(t.Context())
		b.load()
		c.want.Client = "the-client"
		if got := b.login.held.grant; err == nil || got != c.want {
			t.Errorf("%s: %v, cut: %t, revoked: %t", c.what, err, got.Cut, got.Revoked)
		}
	}

	b := newBox(t) // a login that comes after it is not revoked
	b.login.held.Revoked = true
	b.says(200, login(realNew, realNext))
	passed(t, "a renewal", b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0])))
	if b.load(); b.login.held.Revoked {
		t.Error("a new login passes for revoked")
	}
}

func TestLogout(t *testing.T) {
	for what, c := range map[string]struct {
		revoke, model, renew int
		body                 string
		gone                 bool
	}{
		"revoked":                      {200, 401, 400, invalid, true},
		"run again":                    {400, 401, 400, invalid, true},
		"still valid":                  {200, 200, 400, invalid, false},
		"expired, but can be renewed":  {500, 401, 200, login(realNew, realNext), false},
		"renewed, with no login given": {500, 401, 200, `x`, false},
		"a renewal refused for else":   {200, 401, 400, `{"error":"invalid_request"}`, false},
		"Anthropic is down":            {200, 401, 503, `invalid_grant`, false},
		"no network":                   {0, 401, 400, "", false},
		"no network for the check":     {200, 0, 400, "", false},
	} {
		b := newBox(t)
		var revoked []string
		b.login.client = &http.Client{Transport: wire(func(r *http.Request) (int, string) {
			sent := ""
			if r.Body != nil {
				all, _ := io.ReadAll(r.Body)
				sent = string(all)
			}
			switch r.URL.String() {
			case "https://" + tokenHost + revokePath:
				revoked = append(revoked, sent)
				return c.revoke, "{}"
			case tokens:
				return c.renew, c.body
			case api + "/v1/models?limit=1":
				if r.Header.Get("Authorization") != "Bearer "+realLogin {
					t.Errorf("%s: checked with another login", what)
				}
				return c.model, "{}"
			}
			t.Errorf("%s: a call to %s", what, r.URL)
			return 0, ""
		})}
		err := b.login.Logout(t.Context())
		if gone := err == nil && b.store.b == nil && !b.login.SignedIn(); gone != c.gone || !gone && b.store.b == nil {
			t.Errorf("%s: %v, the login kept: %t", what, err, b.store.b != nil)
		}
		if err != nil && strings.Contains(err.Error(), "ant-") {
			t.Errorf("%s: the error holds a secret", what)
		}
		if c.revoke != 0 && (len(revoked) != 2 || // Anthropic refuses one that does not say which token it is
			!strings.Contains(revoked[0], `"token":"`+realRenew+`","token_type_hint":"refresh_token"`) ||
			!strings.Contains(revoked[1], `"token":"`+realLogin+`","token_type_hint":"access_token"`)) {
			t.Errorf("%s: %d logouts", what, len(revoked))
		}
		if c.body == login(realNew, realNext) && b.login.held.Refresh != realNext {
			t.Errorf("%s: the renewed login is lost", what)
		}
	}
}
