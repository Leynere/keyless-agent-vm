// Package github holds what a sandbox may do on GitHub, as the bot, from its forks (docs/plan.md, "Fork mode" and "The
// proxy"): push its own branches to its forks, open pull requests from them on the upstreams, and comment on those.
// Everything else is only read. The proxy adds the token, and only to requests tied to a repo of the sandbox.
package github

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

const (
	apiHost = "api.github.com"
	webHost = "github.com" // git's, and the site's
)

// Repo is a repo as the API gives it.
type Repo struct {
	Name string // owner/name
	ID   string // node_id, which GraphQL names it by
}

// Access is what the config of a sandbox gives it.
type Access struct {
	Bot       string        // the bot's login
	Token     func() string // the sandbox's own, which can be replaced while it runs
	Branches  string        // what the names of its branches start with: bot/<name>-<id>/
	Repos     []string      // github.repos
	Upstreams []Repo
	Forks     []Repo // the bot's, of the upstreams
	Client    *http.Client
}

var (
	repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$`)
	prefix   = regexp.MustCompile(`^bot/[a-z0-9][a-z0-9-]*-[a-z0-9]+/$`)
	// branch is stricter than git: what is read here must mean the same to GitHub.
	branch = regexp.MustCompile(`^[\pL\pN_#+=@,-][\pL\pN_#+=@,.-]*(/[\pL\pN_#+=@,-][\pL\pN_#+=@,.-]*)*$`)
	number = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
)

type rules struct {
	Access
	client *http.Client

	mu    sync.Mutex
	known map[string]bool // what GitHub answered yes to: an author, which does not change, and a repo that is public
}

// Rules gives the proxy its rules for GitHub's hosts. They name no service: what is written there can become public, so no
// forbidden value is exempt.
func (a Access) Rules() (map[string]*proxy.Rule, error) {
	if a.Bot == "" || a.Token == nil || a.Client == nil || !prefix.MatchString(a.Branches) {
		return nil, errors.New("the GitHub identity misses its account, its token or the name of its branches")
	}
	names := slices.Clone(a.Repos)
	for _, r := range slices.Concat(a.Upstreams, a.Forks) {
		if r.ID == "" {
			return nil, fmt.Errorf("the repo %s has no id", r.Name)
		}
		names = append(names, r.Name)
	}
	for _, name := range names {
		if !repoName.MatchString(name) {
			return nil, fmt.Errorf("%q is not a repo of GitHub", name)
		}
	}
	for _, f := range a.Forks {
		if owner, _, _ := strings.Cut(f.Name, "/"); !strings.EqualFold(owner, a.Bot) {
			return nil, fmt.Errorf("%s is not a fork of the bot's", f.Name)
		}
	}
	a.Repos = names
	client := *a.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // a repo that moved is not the one listed
	if client.Timeout == 0 {
		client.Timeout = 30 * time.Second
	}
	g := &rules{Access: a, client: &client, known: map[string]bool{}}
	return map[string]*proxy.Rule{
		apiHost: {Admit: g.admitAPI, Body: g.judgeAPI, Refusal: refusalAPI, LogPath: true},
		webHost: {Admit: g.admitGit, Body: g.judgePush, Parts: unpack, Answer: answerPush, Refusal: refusalGit, LogPath: true},
	}, nil
}

func (g *rules) listed(name string) bool { return contains(g.Repos, name) }

func (g *rules) upstream(name string) bool {
	return slices.ContainsFunc(g.Upstreams, func(r Repo) bool { return strings.EqualFold(r.Name, name) })
}

func (g *rules) fork(name string) bool {
	return slices.ContainsFunc(g.Forks, func(r Repo) bool { return strings.EqualFold(r.Name, name) })
}

func contains(names []string, name string) bool {
	return slices.ContainsFunc(names, func(one string) bool { return strings.EqualFold(one, name) })
}

// ownBranch says whether a branch, without refs/heads/, is one that this sandbox may change.
func (g *rules) ownBranch(name string) bool {
	rest, ok := strings.CutPrefix(name, g.Branches)
	return ok && branch.MatchString(rest) && !strings.Contains(rest, "..") && !strings.HasSuffix(rest, ".") && !strings.HasSuffix(rest, ".lock")
}

// ownHead says whether the head of a pull request, "<login>:<branch>", is a branch of this sandbox in the bot's fork.
func (g *rules) ownHead(head string) bool {
	login, name, ok := strings.Cut(head, ":")
	return ok && strings.EqualFold(login, g.Bot) && g.ownBranch(name)
}

// segments cuts a path that means the same to every reader, and gives nil for another one: the token is added only where
// the repo is sure. The segments stay encoded, so a name spelt in another way is not the one of a rule.
func segments(u *url.URL) []string {
	all := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if u.Path == "/" {
		return []string{}
	}
	if strings.ContainsAny(u.Path, "\\\x00") {
		return nil
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(u.Path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return nil
		}
	}
	return all
}

// logins are the parameters of a URL that GitHub took a login in.
var logins = []string{"access_token", "client_id", "client_secret"}

func withoutLogin(query string) string {
	if query == "" {
		return ""
	}
	return strings.Join(slices.DeleteFunc(strings.Split(query, "&"), func(pair string) bool {
		for one := range strings.SplitSeq(pair, ";") { // which some servers read as &
			name, _, _ := strings.Cut(one, "=")
			plain, err := url.QueryUnescape(name)
			if err != nil || slices.ContainsFunc(logins, func(login string) bool { return strings.Contains(strings.ToLower(plain), login) }) {
				return true
			}
		}
		return false
	}), "&")
}

func (g *rules) signAPI(r *http.Request) { r.Header.Set("Authorization", "Bearer "+g.Token()) }

func (g *rules) signGit(r *http.Request) {
	r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+g.Token())))
}

// ask reads something from the API with the sandbox's token, for a rule that depends on it.
func (g *rules) ask(ctx context.Context, path string, into any) error {
	failed := errors.New("GitHub did not answer a question that this request depends on: try again, or check that it exists")
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+apiHost+path, nil) //nolint:gosec // always GitHub's API: the path is made of a listed or checked name and a number
	if err != nil {
		return failed
	}
	g.signAPI(r)
	r.Header.Set("Accept", "application/vnd.github+json")
	answer, err := g.client.Do(r) //nolint:gosec // the same
	if err != nil {
		return failed
	}
	defer answer.Body.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(answer.Body, 4<<20))
	if err != nil || answer.StatusCode != http.StatusOK || json.Unmarshal(b, into) != nil {
		return failed
	}
	return nil
}

const maxKnown = 1000

// once asks GitHub a question whose yes stays true.
func (g *rules) once(question string, ask func() (bool, error)) (bool, error) {
	g.mu.Lock()
	yes := g.known[question]
	g.mu.Unlock()
	if yes {
		return true, nil
	}
	yes, err := ask()
	if err != nil || !yes {
		return false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.known) >= maxKnown {
		clear(g.known)
	}
	g.known[question] = true
	return true, nil
}

type user struct {
	Login string `json:"login"`
}

// ownPull says whether a pull request is one that the bot opened.
func (g *rules) ownPull(ctx context.Context, repo, n string) (bool, error) {
	return g.once("pull "+strings.ToLower(repo)+" "+n, func() (bool, error) {
		var issue struct {
			User user            `json:"user"`
			Pull *map[string]any `json:"pull_request"` // an issue has none
		}
		err := g.ask(ctx, "/repos/"+repo+"/issues/"+n, &issue)
		return issue.Pull != nil && strings.EqualFold(issue.User.Login, g.Bot), err
	})
}

// ownComment says whether a comment is one that the bot wrote.
func (g *rules) ownComment(ctx context.Context, repo, id string) (bool, error) {
	return g.once("comment "+strings.ToLower(repo)+" "+id, func() (bool, error) {
		var comment struct {
			User user `json:"user"`
		}
		err := g.ask(ctx, "/repos/"+repo+"/issues/comments/"+id, &comment)
		return strings.EqualFold(comment.User.Login, g.Bot), err
	})
}

func (g *rules) public(ctx context.Context, repo string) (bool, error) {
	return g.once("public "+strings.ToLower(repo), func() (bool, error) {
		var one struct {
			Private *bool `json:"private"`
		}
		err := g.ask(ctx, "/repos/"+repo, &one)
		return one.Private != nil && !*one.Private, err
	})
}
