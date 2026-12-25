package github

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

const (
	token = "the-token-of-this-sandbox"
	api   = "https://api.github.com"
	web   = "https://github.com"
	own   = "the-bot:bot/dev-a1/work"
)

// fake is GitHub's API, as a transport: it keeps what it was asked.
type fake struct {
	answers map[string]string
	asked   []string
}

func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Host != "api.github.com" || r.Method != http.MethodGet {
		return nil, errors.New("not a question of the proxy's")
	}
	f.asked = append(f.asked, r.URL.Path)
	status, text := http.StatusOK, f.answers[r.URL.Path]
	if text == "" {
		status = http.StatusNotFound
	}
	if text == "moved" {
		status, text = http.StatusMovedPermanently, f.answers["/repos/owner/project/issues/1"]
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Location": {api + "/repos/owner/project/issues/1"}}, Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
}

func access(f *fake) Access {
	return Access{
		Bot: "the-bot", Token: func() string { return token }, Branches: "bot/dev-a1/", Repos: []string{"owner/other"},
		Upstreams: []Repo{{"owner/project", "R_up"}}, Forks: []Repo{{"the-bot/project", "R_fork"}}, Client: &http.Client{Transport: f},
	}
}

func rulesOf(t testing.TB) (map[string]*proxy.Rule, *fake) {
	t.Helper()
	f := &fake{answers: map[string]string{
		"/repos/owner/project/issues/1":            `{"user":{"login":"The-Bot"},"pull_request":{"url":"x"}}`,
		"/repos/owner/project/issues/2":            `{"user":{"login":"owner"},"pull_request":{"url":"x"}}`,
		"/repos/owner/project/issues/3":            `{"user":{"login":"the-bot"}}`,
		"/repos/owner/project/issues/4":            `{"pull_request":{"url":"x"}}`,
		"/repos/owner/project/issues/5":            `moved`,
		"/repos/owner/project/issues/6":            `not JSON`,
		"/repos/owner/project/issues/01":           `{"user":{"login":"the-bot"},"pull_request":{"url":"x"}}`,
		"/repos/owner/project/issues/comments/10":  `{"user":{"login":"the-bot"}}`,
		"/repos/owner/project/issues/comments/11":  `{"user":{"login":"owner"}}`,
		"/repos/jdx/mise":                          `{"private":false}`,
		"/repos/secret/thing":                      `{"private":true}`,
		"/repos/silent/thing":                      `{}`,
		"/repos/owner/project/issues/comments/100": `{"user":{"login":"the-bot-2"}}`,
	}}
	rules, err := access(f).Rules()
	if err != nil {
		t.Fatal(err)
	}
	return rules, f
}

// ask gives a request to the rule of its host, as the proxy does.
func ask(t testing.TB, rules map[string]*proxy.Rule, method, to, body string, headers ...string) (*http.Request, string, error) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, to, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	for pair := range slices.Chunk(headers, 2) {
		r.Header.Set(pair[0], pair[1])
	}
	rule := rules[r.URL.Host]
	if len(rule.Services) > 0 || rule.Unchecked || rule.Plain {
		t.Fatal("a forbidden value could pass to GitHub")
	}
	if err := rule.Admit(r); err != nil {
		return r, "", err
	}
	if method == http.MethodGet || method == http.MethodHead {
		return r, "", nil
	}
	asks, err := rule.Body(r, []byte(body))
	return r, asks, err
}

func TestAPIWrites(t *testing.T) {
	pulls, comments := api+"/repos/owner/project/pulls", api+"/repos/owner/project/issues/1/comments"
	opened := `{"title":"A","head":"` + own + `","base":"main","body":"b","draft":true,"maintainer_can_modify":true}`
	for name, c := range map[string][]string{
		"a pull request":            {"POST", pulls, opened},
		"in other letters":          {"POST", api + "/repos/Owner/PROJECT/pulls", `{"title":"A","head":"The-Bot:bot/dev-a1/work","base":"main"}`},
		"a comment on its own":      {"POST", comments, `{"body":"b"}`},
		"an edit of its comment":    {"PATCH", api + "/repos/owner/project/issues/comments/10", `{"body":"b"}`},
		"its comment deleted":       {"DELETE", api + "/repos/owner/project/issues/comments/10", ""},
		"a branch with a subfolder": {"POST", pulls, `{"title":"A","head":"the-bot:bot/dev-a1/fix/été_1.2","base":"main"}`},
	} {
		rules, _ := rulesOf(t)
		r, _, err := ask(t, rules, c[0], c[1], c[2], "Authorization", "Bearer attacker", "Cookie", "a=b", "X-Http-Method-Override", "DELETE")
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || r.Header.Get("X-Http-Method-Override") != "" {
			t.Errorf("%s: %v", name, r.Header)
		}
	}
	head := func(s string) string { return `{"title":"A","base":"main","head":"` + s + `"}` }
	for name, c := range map[string][]string{
		"a pull request elsewhere":          {"POST", api + "/repos/owner/other/pulls", opened},
		"on its own fork":                   {"POST", api + "/repos/the-bot/project/pulls", opened},
		"on a repo that is not listed":      {"POST", api + "/repos/somebody/else/pulls", opened},
		"from another branch":               {"POST", pulls, head("the-bot:main")},
		"from another sandbox's branch":     {"POST", pulls, head("the-bot:bot/dev-b2/work")},
		"from its prefix alone":             {"POST", pulls, head("the-bot:bot/dev-a1/")},
		"from a path that goes up":          {"POST", pulls, head("the-bot:bot/dev-a1/../../main")},
		"from another account":              {"POST", pulls, head("somebody:bot/dev-a1/work")},
		"from no account":                   {"POST", pulls, head("bot/dev-a1/work")},
		"from two accounts":                 {"POST", pulls, head("the-bot:owner:bot/dev-a1/work")},
		"with two dots":                     {"POST", pulls, head("the-bot:bot/dev-a1/a..b")},
		"with a last dot":                   {"POST", pulls, head("the-bot:bot/dev-a1/a.")},
		"with git's lock":                   {"POST", pulls, head("the-bot:bot/dev-a1/a.lock")},
		"with a space":                      {"POST", pulls, head("the-bot:bot/dev-a1/work x")},
		"with a line break":                 {"POST", pulls, head(`the-bot:bot/dev-a1/work\n`)},
		"without a head":                    {"POST", pulls, `{"title":"A","base":"main"}`},
		"with a head that is not text":      {"POST", pulls, `{"title":"A","base":"main","head":["` + own + `"]}`},
		"with two heads":                    {"POST", pulls, `{"head":"the-bot:main","title":"A","base":"main","head":"` + own + `"}`},
		"with a head in capitals":           {"POST", pulls, `{"Head":"the-bot:main","title":"A","base":"main","head":"` + own + `"}`},
		"from an issue":                     {"POST", pulls, `{"issue":1,"base":"main","head":"` + own + `"}`},
		"from another repo":                 {"POST", pulls, `{"title":"A","base":"main","head":"` + own + `","head_repo":"x"}`},
		"not JSON":                          {"POST", pulls, "title=A&head=" + own},
		"a list":                            {"POST", pulls, "[" + opened + "]"},
		"nothing":                           {"POST", pulls, ""},
		"null":                              {"POST", comments, "null"},
		"two objects":                       {"POST", pulls, opened + opened},
		"a form":                            {"POST", pulls, opened, "Content-Type", "application/x-www-form-urlencoded"},
		"no type":                           {"POST", pulls, opened, "Content-Type", ""},
		"a method in the URL":               {"POST", pulls + "?_method=delete", opened},
		"a method in the body":              {"POST", comments, `{"body":"b","_method":"delete"}`},
		"a comment on the owner's":          {"POST", api + "/repos/owner/project/issues/2/comments", `{"body":"b"}`},
		"a comment on an issue":             {"POST", api + "/repos/owner/project/issues/3/comments", `{"body":"b"}`},
		"a comment on nobody's":             {"POST", api + "/repos/owner/project/issues/4/comments", `{"body":"b"}`},
		"a comment on a moved one":          {"POST", api + "/repos/owner/project/issues/5/comments", `{"body":"b"}`},
		"a comment on one that is unclear":  {"POST", api + "/repos/owner/project/issues/6/comments", `{"body":"b"}`},
		"a comment on one that is not":      {"POST", api + "/repos/owner/project/issues/9/comments", `{"body":"b"}`},
		"a comment on number 01":            {"POST", api + "/repos/owner/project/issues/01/comments", `{"body":"b"}`},
		"a comment elsewhere":               {"POST", api + "/repos/owner/other/issues/1/comments", `{"body":"b"}`},
		"the owner's comment edited":        {"PATCH", api + "/repos/owner/project/issues/comments/11", `{"body":"b"}`},
		"the owner's comment deleted":       {"DELETE", api + "/repos/owner/project/issues/comments/11", ""},
		"a like-named account's comment":    {"DELETE", api + "/repos/owner/project/issues/comments/100", ""},
		"a deletion with a body":            {"DELETE", api + "/repos/owner/project/issues/comments/10", "{}"},
		"a comment put":                     {"PUT", api + "/repos/owner/project/issues/comments/10", `{"body":"b"}`},
		"an issue":                          {"POST", api + "/repos/owner/project/issues", `{"title":"A"}`},
		"its pull request edited":           {"PATCH", pulls + "/1", `{"body":"b"}`},
		"a merge":                           {"PUT", pulls + "/1/merge", "{}"},
		"an approval":                       {"POST", pulls + "/1/reviews", `{"event":"APPROVE"}`},
		"a new repo":                        {"POST", api + "/user/repos", `{"name":"x"}`},
		"a repo from a template":            {"POST", api + "/repos/owner/project/generate", `{"name":"x"}`},
		"a fork":                            {"POST", api + "/repos/owner/project/forks", "{}"},
		"a gist":                            {"POST", api + "/gists", `{"files":{}}`},
		"a transfer":                        {"POST", api + "/repos/the-bot/project/transfer", `{"new_owner":"x"}`},
		"the wiki turned on":                {"PATCH", api + "/repos/the-bot/project", `{"has_wiki":true}`},
		"the fork deleted":                  {"DELETE", api + "/repos/the-bot/project", ""},
		"a collaborator":                    {"PUT", api + "/repos/the-bot/project/collaborators/x", "{}"},
		"an invitation accepted":            {"PATCH", api + "/user/repository_invitations/1", ""},
		"a deploy key":                      {"POST", api + "/repos/the-bot/project/keys", `{"key":"x"}`},
		"a webhook":                         {"POST", api + "/repos/the-bot/project/hooks", `{"config":{}}`},
		"Actions turned on":                 {"PUT", api + "/repos/the-bot/project/actions/permissions", `{"enabled":true}`},
		"a release":                         {"POST", api + "/repos/the-bot/project/releases", `{"tag_name":"v1"}`},
		"a status":                          {"POST", api + "/repos/owner/project/statuses/1", `{"state":"success"}`},
		"a dispatch":                        {"POST", api + "/repos/owner/project/dispatches", `{"event_type":"x"}`},
		"a workflow started":                {"POST", api + "/repos/owner/project/actions/workflows/1/dispatches", `{"ref":"main"}`},
		"a workflow approved":               {"POST", api + "/repos/owner/project/actions/runs/1/approve", ""},
		"a workflow run again":              {"POST", api + "/repos/owner/project/actions/runs/1/rerun", ""},
		"a branch made without git":         {"POST", api + "/repos/the-bot/project/git/refs", `{"ref":"refs/heads/bot/dev-a1/x"}`},
		"a file written without git":        {"PUT", api + "/repos/the-bot/project/contents/a", `{"content":""}`},
		"the fork synced":                   {"POST", api + "/repos/the-bot/project/merge-upstream", `{"branch":"main"}`},
		"a path that goes up":               {"POST", api + "/repos/owner/project/issues/../../../the-bot/project/pulls", opened},
		"a path that goes up, encoded":      {"POST", api + "/repos/owner/project%2f..%2f..%2fx/pulls", opened},
		"an encoded letter":                 {"POST", api + "/repos/owner/projec%74/pulls", opened},
		"two slashes":                       {"POST", api + "//repos/owner/project/pulls", opened},
		"a last slash":                      {"POST", pulls + "/", opened},
		"another method":                    {"LINK", pulls, opened},
		"GraphQL by another method":         {"PUT", api + "/graphql", `{"query":"{viewer{login}}"}`},
		"GraphQL at the older server's URL": {"POST", api + "/api/graphql", `{"query":"{viewer{login}}"}`},
	} {
		rules, _ := rulesOf(t)
		if _, _, err := ask(t, rules, c[0], c[1], c[2], c[3:]...); err == nil {
			t.Errorf("%s passes", name)
		}
	}
	// A yes is asked for once, a no each time: a pull request can be opened after it.
	rules, f := rulesOf(t)
	for range 3 {
		_, _, _ = ask(t, rules, "POST", comments, `{"body":"b"}`)
		_, _, _ = ask(t, rules, "POST", api+"/repos/owner/project/issues/2/comments", `{"body":"b"}`)
	}
	if len(f.asked) != 4 {
		t.Errorf("asked: %v", f.asked)
	}
}

func TestAPIReads(t *testing.T) {
	for to, signed := range map[string]bool{
		"/": true, "/user": true, "/rate_limit": true, "/repos/owner/project": true, "/repos/Owner/Other/issues?state=all": true, "/repos/the-bot/project/branches/bot%2Fdev-a1%2Fx": true,
		"/repos/jdx/mise/releases/latest": true, "/repos/jdx/mise/tags": true, "/repos/jdx/mise/git/refs/tags/v1": true, "/repos/jdx/mise/git/matching-refs/tags": true,
		"/repos/jdx/mise": false, "/repos/jdx/mise/git/refs/heads/main": false, "/repos/jdx/mise/issues": false, "/repos/secret/thing/releases": false, "/repos/silent/thing/releases": false, "/repos/no/one/releases": false,
		"/user/repos": false, "/user/emails": false, "/search/code?q=x": false, "/repositories/1": false, "/repos/owner": false, "/users/owner": false,
		"/repos/owner/project/../../../user/repos": false, "/repos/owner/project/%2e%2e/%2e%2e/x": false, "/repos/owner/project%2f..": false, "/repos/owner/project;x/issues": false,
		"//repos/owner/project": false, "/repos/owner/project/": false, "/repos/owner/project/contents/a%5Cb": false, "/repos/owner/project/contents/a%00": false,
	} {
		rules, _ := rulesOf(t)
		r, _, err := ask(t, rules, "GET", api+to, "", "Authorization", "Bearer attacker", "Private-Token", "x", "Time-Zone", "UTC")
		if err != nil {
			t.Errorf("%s: %v", to, err)
		}
		want := ""
		if signed {
			want = "Bearer " + token
		}
		if got := r.Header.Get("Authorization"); got != want || r.Header.Get("Private-Token") != "" || r.Header.Get("Time-Zone") != "UTC" {
			t.Errorf("%s: %v", to, r.Header)
		}
	}
	rules, _ := rulesOf(t)
	r, _, _ := ask(t, rules, "GET", api+"/repos/owner/project/issues?a=1&access_token=x&Access%5Ftoken=x&client_secret&b=%20&%zz=1&%5Baccess_token%5D=x&access_token%5B%5D=x&c=1;access_token=x", "")
	if r.URL.RawQuery != "a=1&b=%20" {
		t.Errorf("a login in the URL: %s", r.URL.RawQuery)
	}
	if _, _, err := ask(t, rules, "GET", api+"/user", "x"); err == nil {
		t.Error("a read with a body passes")
	}
}

func graphQL(document string, variables map[string]any) string {
	b, _ := json.Marshal(map[string]any{"query": document, "variables": variables})
	return string(b)
}

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestGraphQL(t *testing.T) {
	const doc = "mutation PullRequestCreate($input: CreatePullRequestInput!) { createPullRequest(input: $input) { pullRequest { id url } } }"
	input := func(pairs ...any) map[string]any {
		all := map[string]any{"repositoryId": "R_up", "headRefName": own, "baseRefName": "main", "title": "A", "body": "mutation { mergePullRequest }", "draft": false, "maintainerCanModify": true}
		for pair := range slices.Chunk(pairs, 2) {
			all[pair[0].(string)] = pair[1]
		}
		return map[string]any{"input": all}
	}
	for name, c := range map[string]struct{ body, asks string }{
		"a query":                   {graphQL("query A($o: String!) { repository(owner: $o, name: \"x\") { id } viewer { login } }", map[string]any{"o": "owner"}), "query repository, viewer"},
		"a short query":             {`{"query":"{ viewer { login } }"}`, "query viewer"},
		"a query with a fragment":   {graphQL("fragment F on Query { viewer { login } } query { ...F }", nil), "query a fragment"},
		"a word that means nothing": {graphQL(`query($q: String!) { search(query: $q, type: ISSUE, first: 1) { issueCount } }`, map[string]any{"q": "mutation { x }"}), "query search"},
		"a type of GitHub's":        {graphQL("{ __schema { mutationType { name } subscriptionType { name } } }", nil), "query __schema"},
		"its own name":              {`{"operationName":"A","query":"query A { viewer { login } }"}`, "query viewer"},
		"variables that are null":   {`{"query":"{ viewer { login } }","variables":null,"operationName":null}`, "query viewer"},
		"gh pr create":              {graphQL(doc, input()), "mutation createPullRequest"},
		"with the fork's id":        {graphQL(doc, input("headRepositoryId", "R_fork", "headRefName", "bot/dev-a1/work")), "mutation createPullRequest"},
		"with the fork's id, named": {graphQL(doc, input("headRepositoryId", "R_fork")), "mutation createPullRequest"},
		"under another name":        {graphQL(strings.Replace(doc, "createPullRequest(", "a: createPullRequest(", 1), input()), "mutation createPullRequest"},
		"written in the document":   {graphQL(`mutation($h: String!) { createPullRequest(input: {repositoryId: "R_up", headRefName: $h, baseRefName: "main", title: "A", draft: true, body: null}) { clientMutationId } }`, map[string]any{"h": own}), "mutation createPullRequest"},
	} {
		rules, _ := rulesOf(t)
		r, asks, err := ask(t, rules, "POST", api+"/graphql", c.body)
		if err != nil || asks != c.asks || r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("%s: %q %v", name, asks, err)
		}
	}
	merge := `mutation { mergePullRequest(input: {pullRequestId: "x"}) { clientMutationId } }`
	written := func(fields string) string {
		return graphQL("mutation($x: String = \"R_up\") { createPullRequest(input: {"+fields+"}) { clientMutationId } }", nil)
	}
	good := `repositoryId: "R_up", headRefName: "` + own + `"`
	for name, body := range map[string]string{
		"a merge":                       graphQL(merge, nil),
		"after a comma":                 graphQL(",,"+merge, nil),
		"after a byte-order mark":       graphQL("\ufeff"+merge, nil),
		"after a comment":               graphQL("# a query\r"+merge, nil),
		"after a comment, control":      graphQL("# a query\u0085"+merge, nil),
		"after a comment, NUL":          graphQL("# a query\x00"+merge, nil),
		"named query":                   graphQL("mutation query { mergePullRequest(input: {}) { x } }", nil),
		"in a fragment":                 graphQL("mutation { ...F } fragment F on Mutation { mergePullRequest(input: {}) { x } }", nil),
		"in a fragment in line":         graphQL("mutation { ... on Mutation { mergePullRequest(input: {}) { x } } }", nil),
		"after a query, control":        graphQL("{ viewer { login } } # x\u0085"+merge, nil),
		"behind a query":                graphQL("query A { viewer { login } } "+strings.Replace(merge, "mutation", "mutation B", 1), nil),
		"two queries":                   graphQL("query A { viewer { login } } query B { viewer { login } }", nil),
		"named createPullRequest":       graphQL("mutation createPullRequest { createPullRequest: mergePullRequest(input: {}) { x } }", nil),
		"named so, with its input":      graphQL("mutation($input: X) { createPullRequest: mergePullRequest(input: $input) { x } }", input()),
		"a subscription with its input": graphQL("subscription($input: X) { createPullRequest(input: $input) { x } }", input()),
		"with a word that writes":       graphQL(`{ search(query: "mutation { x }", type: ISSUE, first: 1) { issueCount } }`, nil),
		"with a subscription's word":    graphQL("{ viewer { login } } # subscription", nil),
		"six quotes":                    `{"operationName":"M","query":` + quoted("query Q { nodes(ids: [\"\"\"x\"\"\"\"\"\" \"]) { id } } mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } } #\"\"\"]) { id } }") + "}",
		"three quotes, escaped once":    graphQL("query Q { nodes(ids: [\"\"\"\\\"\"\"\"]) { id } } mutation M { mergePullRequest(input: {}) { x } } #\"\"\"]) { id } }", nil),
		"three quotes, escaped after":   graphQL("query Q { nodes(ids: [\"\"\"a\"\\\"\"\"]) { id } } mutation M { mergePullRequest(input: {}) { x } } #\"\"\"]) { id } }", nil),
		"a line that ends with CR":      graphQL("#\rquery { search(type: ISSUE, first: 1, query: \"\"\"\nmutation { mergePullRequest(input: {}) { x } }\n#\r\"\"\") { issueCount } }", nil),
		"another operation's name":      `{"operationName":"B","query":"query A { viewer { login } }"}`,
		"a name for no name":            `{"operationName":"B","query":"{ viewer { login } }"}`,
		"written, with a comment":       strings.Replace(written(good), "mutation(", "# x\\nmutation(", 1),
		"written, on several lines":     written(good + `, body: """x"""`),
		"written, with an escape":       written(good + `, body: "\u0061"`),
		"written, with the word":        written(good + `, body: "mutation "`),
		"with a second one":             graphQL("mutation($input: X) { createPullRequest(input: $input) { x } addComment(input: {}) { x } }", input()),
		"twice":                         graphQL("mutation($input: X) { a: createPullRequest(input: $input) { x } b: createPullRequest(input: $input) { x } }", input()),
		"a subscription":                graphQL("subscription { x }", nil),
		"no document":                   `{"variables":{}}`,
		"a document that is not text":   `{"query":["{viewer{login}}"]}`,
		"an empty document":             graphQL("", nil),
		"only a fragment":               graphQL("fragment F on Query { x }", nil),
		"not GraphQL":                   graphQL("mutation {", nil),
		"too long":                      graphQL("{ "+strings.Repeat("a ", maxTokens)+"}", nil),
		"too deep":                      graphQL(strings.Repeat("{a", maxTokens), nil),
		"several requests":              "[" + graphQL("{ viewer { login } }", nil) + "]",
		"two documents":                 `{"query":"mutation{x}","query":"{ viewer { login } }"}`,
		"a stored document":             `{"query":"{ viewer { login } }","extensions":{"persistedQuery":{}}}`,
		"a stored document's id":        `{"id":"1","query":"{ viewer { login } }"}`,
		"a login":                       graphQL(`{ repository(owner: "owner", name: "project") { t: tempCloneToken } }`, nil),
		"a login in a fragment":         graphQL(`{ ...F } fragment F on Query { repository(owner: "o", name: "p") { ... on Repository { tempCloneToken } } }`, nil),
		"on another repo":               graphQL(doc, input("repositoryId", "R_other")),
		"on its fork":                   graphQL(doc, input("repositoryId", "R_fork")),
		"on no repo":                    graphQL(doc, input("repositoryId", nil)),
		"on a list of repos":            graphQL(doc, input("repositoryId", []string{"R_up"})),
		"from another branch":           graphQL(doc, input("headRefName", "the-bot:main")),
		"from another account":          graphQL(doc, input("headRefName", "somebody:bot/dev-a1/work")),
		"from no account":               graphQL(doc, input("headRefName", "bot/dev-a1/work")),
		"from another repo":             graphQL(doc, input("headRepositoryId", "R_other")),
		"from a branch of its fork":     graphQL(doc, input("headRepositoryId", "R_fork", "headRefName", "main")),
		"with an unknown field":         graphQL(doc, input("repository_id", "R_other")),
		"without its variable":          graphQL(doc, nil),
		"with variables in text":        `{"query":"` + doc + `","variables":"{\"input\":{}}"}`,
		"with a variable written twice": `{"query":"` + doc + `","variables":{"input":{"repositoryId":"R_other","headRefName":"` + own + `","repositoryId":"R_up"}}}`,
		"without an input":              graphQL("mutation { createPullRequest { x } }", nil),
		"with two inputs":               graphQL("mutation($input: X) { createPullRequest(input: $input, input: {}) { x } }", input()),
		"with an input that is text":    graphQL(`mutation { createPullRequest(input: "x") { x } }`, nil),
		"written, with a repo twice":    written(`repositoryId: "R_other", ` + good),
		"written, from a default repo":  written(good + `, headRepositoryId: $x`),
		"written, with a default":       written(`repositoryId: $x, headRefName: "` + own + `"`),
		"written, with a list":          written(good + `, body: ["x"]`),
		"written, on another repo":      written(`repositoryId: "R_other", headRefName: "` + own + `"`),
	} {
		rules, _ := rulesOf(t)
		if _, _, err := ask(t, rules, "POST", api+"/graphql", body); err == nil {
			t.Errorf("%s passes", name)
		}
	}
	rules, _ := rulesOf(t)
	if _, _, err := ask(t, rules, "POST", api+"/graphql", graphQL("mutation { addComment(input: {}) { x } }", nil)); err == nil || !strings.Contains(err.Error(), "gh api repos/") {
		t.Errorf("no REST call to use instead: %v", err)
	}
	if _, asks, _ := ask(t, rules, "POST", api+"/graphql", graphQL("{ "+strings.Repeat("a ", 50)+"}", nil)); asks != "query "+strings.Repeat("a, ", 10)+"more" {
		t.Errorf("the log: %s", asks)
	}
}

func TestGit(t *testing.T) {
	const one, none = "1111111111111111111111111111111111111111", "0000000000000000000000000000000000000000"
	refs := "/info/refs?service=git-"
	basic := func(r *http.Request) bool {
		_, password, _ := r.BasicAuth()
		return password == token
	}
	for to, signed := range map[string]bool{
		"/owner/project" + refs + "upload-pack": true, "/Owner/Project.git" + refs + "upload-pack": true, "/the-bot/project.git" + refs + "receive-pack": true, "/the-bot/project.GIT" + refs + "receive-pack": true,
		"/somebody/else" + refs + "upload-pack": false, "/owner/project": false, "/owner/project.git/info/refs": false, "/owner/project/info/refs?service=git-upload-pack&x=1": false, "/settings/tokens": false,
	} {
		rules, _ := rulesOf(t)
		r, _, err := ask(t, rules, "GET", web+to, "", "Authorization", "Basic YTpi", "Cookie", "user_session=x")
		if err != nil || basic(r) != signed || !signed && r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("%s: %v %v", to, r.Header, err)
		}
	}
	head := func(from, to, ref string) string {
		line := from + " " + to + " " + ref + "\x00report-status"
		return "00" + strings.ToLower(string("0123456789abcdef"[(len(line)+4)>>4])+string("0123456789abcdef"[(len(line)+4)&15])) + line
	}
	pushed := []string{"Content-Type", "application/x-git-receive-pack-request"}
	fetched := []string{"Content-Type", "application/x-git-upload-pack-request"}
	fork := web + "/the-bot/project.git/git-receive-pack"
	for name, c := range map[string]struct {
		args []string
		asks string
		ok   bool
	}{
		"a fetch":                   {append([]string{web + "/owner/project/git-upload-pack", "0032want"}, fetched...), "", true},
		"a fetch from anywhere":     {append([]string{web + "/somebody/else/git-upload-pack", "0032want"}, fetched...), "", true},
		"a push":                    {append([]string{fork, head(none, one, "refs/heads/bot/dev-a1/x") + "0000PACK"}, pushed...), "push refs/heads/bot/dev-a1/x", true},
		"a deletion":                {append([]string{fork, head(one, none, "refs/heads/bot/dev-a1/x") + "0000"}, pushed...), "delete refs/heads/bot/dev-a1/x", true},
		"a try":                     {append([]string{fork, "0000"}, pushed...), "", true},
		"to main":                   {append([]string{fork, head(one, one, "refs/heads/main") + "0000PACK"}, pushed...), "", false},
		"main deleted":              {append([]string{fork, head(one, none, "refs/heads/main") + "0000"}, pushed...), "", false},
		"to another's branch":       {append([]string{fork, head(one, one, "refs/heads/bot/dev-b2/x") + "0000PACK"}, pushed...), "", false},
		"a longer name's branch":    {append([]string{fork, head(one, one, "refs/heads/bot/dev-a12/x") + "0000PACK"}, pushed...), "", false},
		"a tag":                     {append([]string{fork, head(none, one, "refs/tags/bot/dev-a1/x") + "0000PACK"}, pushed...), "", false},
		"a pull request's ref":      {append([]string{fork, head(none, one, "refs/pull/1/head") + "0000PACK"}, pushed...), "", false},
		"up":                        {append([]string{fork, head(none, one, "refs/heads/bot/dev-a1/../../main") + "0000PACK"}, pushed...), "", false},
		"the upstream":              {append([]string{web + "/owner/project/git-receive-pack", head(none, one, "refs/heads/bot/dev-a1/x") + "0000PACK"}, pushed...), "", false},
		"a listed repo":             {append([]string{web + "/owner/other/git-receive-pack", "0000"}, pushed...), "", false},
		"anywhere":                  {append([]string{web + "/somebody/else/git-receive-pack", "0000"}, pushed...), "", false},
		"a push as a fetch":         {append([]string{fork, "0000"}, fetched...), "", false},
		"a push with a query":       {append([]string{fork + "?x=1", "0000"}, pushed...), "", false},
		"a compressed push":         {append([]string{fork, "0000", "Content-Encoding", "gzip"}, pushed...), "", false},
		"what is not a push":        {append([]string{fork, "hello"}, pushed...), "", false},
		"nothing":                   {append([]string{fork, ""}, pushed...), "", false},
		"a large file":              {[]string{web + "/the-bot/project.git/info/lfs/objects/batch", "{}"}, "", false},
		"a form of the site":        {[]string{web + "/owner/project/issues", "a=b"}, "", false},
		"a login by the site":       {[]string{web + "/login/oauth/access_token", "a=b"}, "", false},
		"the repo's name in a path": {append([]string{web + "/the-bot/project.git/x/git-receive-pack", "0000"}, pushed...), "", false},
	} {
		rules, _ := rulesOf(t)
		r, asks, err := ask(t, rules, "POST", c.args[0], c.args[1], c.args[2:]...)
		if (err == nil) != c.ok || asks != c.asks {
			t.Errorf("%s: %q %v", name, asks, err)
		}
		if c.ok && basic(r) == strings.Contains(name, "anywhere") {
			t.Errorf("%s: %v", name, r.Header)
		}
	}
	rules, _ := rulesOf(t)
	if r, _, _ := ask(t, rules, "GET", web+"/the-bot/project.git"+refs+"receive-pack", "", "Accept-Encoding", "gzip", "Git-Protocol", "version=2"); len(r.Header["Accept-Encoding"])+len(r.Header["Git-Protocol"]) > 0 {
		t.Errorf("the start of a push could be answered in a way that is not read: %v", r.Header)
	}
	for _, to := range []string{"/owner/project", "/owner/other", "/somebody/else"} {
		rules, _ := rulesOf(t)
		if _, _, err := ask(t, rules, "GET", web+to+refs+"receive-pack", ""); err == nil {
			t.Errorf("the start of a push to %s passes", to)
		}
	}
}

func TestConfig(t *testing.T) {
	for name, change := range map[string]func(*Access){
		"no account":                func(a *Access) { a.Bot = "" },
		"no token":                  func(a *Access) { a.Token = nil },
		"no client":                 func(a *Access) { a.Client = nil },
		"no branches":               func(a *Access) { a.Branches = "" },
		"every branch":              func(a *Access) { a.Branches = "bot/" },
		"branches without an id":    func(a *Access) { a.Branches = "bot/dev/" },
		"branches without an end":   func(a *Access) { a.Branches = "bot/dev-a1" },
		"a repo that is not one":    func(a *Access) { a.Repos = []string{"owner"} },
		"an upstream without an id": func(a *Access) { a.Upstreams[0].ID = "" },
		"a fork of somebody else's": func(a *Access) { a.Forks[0].Name = "owner/project" },
	} {
		a := access(&fake{})
		change(&a)
		if _, err := a.Rules(); err == nil {
			t.Errorf("%s passes", name)
		}
	}
}

func FuzzGraphQL(f *testing.F) {
	for _, s := range []string{"{ viewer { login } }", "mutation { createPullRequest(input: {repositoryId: \"R_up\"}) { x } }", "mutation($input: X) { ...F } fragment F on Mutation { x }", "query A { a } mutation B { b }"} {
		f.Add(graphQL(s, map[string]any{"input": map[string]any{"repositoryId": "R_up", "headRefName": own}}))
	}
	rules, _ := rulesOf(f)
	f.Fuzz(func(t *testing.T, body string) {
		_, asks, err := ask(t, rules, "POST", api+"/graphql", body)
		if err == nil && !strings.HasPrefix(asks, "query ") && asks != "mutation createPullRequest" {
			t.Errorf("%q passes as %q", body, asks)
		}
	})
}
