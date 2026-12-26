package claudecode

import (
	"regexp"
	"slices"
	"strings"
)

const (
	apiHost   = "api.anthropic.com"
	tokenHost = "platform.claude.com" // the sign-in's, and the documentation's
)

// secretOf says which secret goes on a call.
type secretOf int

const (
	account     secretOf = iota // the Claude login
	environment                 // the key of remote control's environment
	session                     // the token of one of its sessions
)

// answerOf says what an answer can hold.
type answerOf int

const (
	plain   answerOf = iota // no secret: one that holds some is blocked
	gives                   // remote control's secrets: they stay here, and placeholders take their place
	streams                 // the conversation, piece by piece: passed on as it comes, unread
)

// bodyOf says what is read in the body of a call.
type bodyOf int

const (
	unread   bodyOf = iota
	question        // to Claude: no MCP server that Anthropic would call for it
	own             // no environment or session but the sandbox's
	created         // the same, and it names an environment of the sandbox
	moved           // the same, and a session in any form is one of the sandbox's
)

type call struct {
	method string
	path   *regexp.Regexp
	secret secretOf
	answer answerOf
	body   bodyOf
}

// calls are the only ones that pass on Anthropic's API: Claude Code's own work, then remote control. Measured in F2 with
// Claude Code 2.1.357 (docs/adr/0002-agents.md): these paths are not documented, so any new version is measured again.
var calls = list([]entry{
	{"POST", `/v1/messages`, account, streams, question},
	{"POST", `/v1/messages/count_tokens`, account, plain, question},
	{"GET", `/v1/models(/[\w.-]+)?`, account, plain, unread},
	{"GET", `/api/hello|/v1/oauth/hello`, account, plain, unread},
	{"GET", `/api/claude_cli/bootstrap`, account, plain, unread},
	{"GET", `/api/claude_code/(settings|policy_limits|organizations/metrics_enabled)`, account, plain, unread},
	{"GET", `/api/claude_code_penguin_mode`, account, plain, unread},
	{"GET", `/api/oauth/(profile|usage|account/settings|claude_cli/roles)`, account, plain, unread},
	{"POST", `/api/oauth/validate`, account, plain, unread},
	{"GET", `/api/organization/claude_code_first_token_date`, account, plain, unread},
	{"GET", `/api/organizations/[0-9a-f-]{36}/model_selector/cc`, account, plain, unread},
	{"GET", `/api/web/domain_info`, account, plain, unread},
	{"POST", `/api/eval/` + flagsKey, account, plain, unread}, // feature flags: remote control does not start without them

	{"POST", devices, account, gives, unread},
	{"POST", bridge, account, gives, own},
	{"DELETE", bridge + `/` + env, account, gives, own},
	{"POST", bridge + `/` + env + `/offline`, account, gives, own},
	{"POST", `/v1/environments/` + env + `/bridge/reconnect`, account, gives, moved},
	{"GET", `/v1/environments/` + env + `/work/poll`, environment, gives, unread},
	{"POST", `/v1/environments/` + env + `/work/[\w-]+/(ack|heartbeat|stop)`, environment, gives, unread},
	{"POST", sessions, account, gives, created},
	{"GET", sessions + `/` + ses, account, gives, unread},
	{"PATCH", sessions + `/` + ses, account, gives, own},
	{"POST", sessions + `/` + ses + `/archive`, account, gives, own},
	{"GET", sessions + `/` + ses + `/worker`, session, plain, unread},
	{"GET", sessions + `/` + ses + `/worker/(events/stream|internal-events)`, session, streams, unread},
	{"PUT", sessions + `/` + ses + `/worker`, session, plain, unread},
	{"POST", sessions + `/` + ses + `/worker/(register|heartbeat)`, session, gives, unread},
	{"POST", sessions + `/` + ses + `/worker/(events|events/delivery|internal-events)`, session, plain, unread},
})

const (
	flagsKey = "sdk-zAZezfDKGoZuXXKe" // Claude Code's own, the same for everybody: with another one, data would go to another project
	devices  = "/api/auth/trusted_devices"
	bridge   = "/v1/environments/bridge"
	sessions = "/v1/code/sessions"
	env      = `(?P<env>env_\w+)`
	ses      = `(?P<ses>(cse|session)_\w+)`
)

type entry struct {
	method, path string
	secret       secretOf
	answer       answerOf
	body         bodyOf
}

func list(entries []entry) []call {
	var all []call
	for _, e := range entries {
		all = append(all, call{e.method, regexp.MustCompile(`^(` + e.path + `)$`), e.secret, e.answer, e.body})
	}
	return all
}

// find gives the call that a request makes, with the environment and the session in its path, or nil.
func find(method, path string) (c *call, environment, session string) {
	if slices.ContainsFunc(strings.Split(path, "/")[1:], func(part string) bool { return part == "" || part == "." || part == ".." }) {
		return nil, "", ""
	}
	for i := range calls {
		c := &calls[i]
		if c.method != method {
			continue
		}
		if m := c.path.FindStringSubmatch(path); m != nil {
			for at, name := range c.path.SubexpNames() {
				switch name {
				case "env":
					environment = m[at]
				case "ses":
					session = m[at]
				}
			}
			return c, environment, session
		}
	}
	return nil, "", ""
}

const instead = "a sandbox's Claude login is only for Claude Code's own work and remote control"

// abouts say what a refused call was for, to whoever reads the refusal. They decide nothing.
var abouts = []struct {
	path *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`^/api/event_logging|^/api/claude_code/metrics|/otlp\b`), "telemetry is not sent from a sandbox: Claude Code works without it"},
	{regexp.MustCompile(`^/v2/ccr-sessions|^/api/artifacts/mcp|/mcp$`), "Anthropic's own MCP servers are not for a sandbox: " + instead},
	{regexp.MustCompile(`mcp_servers|connectors|^/api/directory`), "the account's connectors are not for a sandbox: " + instead},
	{regexp.MustCompile(`^/v1/code/(webhook-)?triggers`), "the account's triggers are not for a sandbox: " + instead},
	{regexp.MustCompile(`^/v1/(code/sessions|sessions|session_ingress)`), "the account's sessions are not for a sandbox, nor are cloud sessions: work in this one"},
	{regexp.MustCompile(`^/v1/(code/)?environment`), "the account's environments are not for a sandbox: " + instead},
	{regexp.MustCompile(`skills|plugins|marketplace`), "the account's skills and plugins are not for a sandbox: put them in the setup folder"},
	{regexp.MustCompile(`^/api/frame`), "the account's artifacts are not for a sandbox: write a file"},
	{regexp.MustCompile(`github|scm`), "the account's GitHub connection is not for a sandbox: use the sandbox's own GitHub identity"},
	{regexp.MustCompile(`^/api/eval/`), "feature flags pass only with Claude Code's own client key"},
}

func about(path string) string {
	for _, a := range abouts {
		if a.path.MatchString(path) {
			return a.what
		}
	}
	return "this call is not on the list of those Claude Code needs: if a new version needs it, the sandbox's owner has to add it"
}

// closed are the hosts where Claude Code sends what a sandbox does not: refused whatever the network's mode.
var closed = map[string]string{
	"mcp-proxy.anthropic.com":            "the account's connectors are not for a sandbox: " + instead,
	"http-intake.logs.us5.datadoghq.com": "telemetry is not sent from a sandbox: Claude Code works without it",
}

// headers are the ones that pass to Anthropic with those of proxy.KeepHeaders, and prefixes what the others start with. From
// the names in Claude Code 2.1.357, the logins and what chooses an organization left out.
var (
	headers  = []string{"Last-Event-Id", "X-App", "X-Service-Name", "X-Session-Uuid"}
	prefixes = []string{"Anthropic-", "X-Cc-", "X-Claude-", "X-Client-", "X-Stainless-"}
	logins   = []string{"Anthropic-Api-Key", "Anthropic-Organization-Id"}
)

func passes(header string) bool {
	return slices.Contains(headers, header) || !slices.Contains(logins, header) &&
		slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(header, p) })
}

// tools are the ones that Anthropic runs on its side, by the start of their type: they reach the internet whatever the
// sandbox's network, so the log names them. The words are these, never the sandbox's.
var tools = []string{"advisor", "code_execution", "tool_search", "web_fetch", "web_search"}
