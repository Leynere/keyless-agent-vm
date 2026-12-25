package github

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

// passed are the headers of GitHub's API that no rule needs to look at. Not X-HTTP-Method-Override, which would make of a
// request another one than the proxy read.
var passed = []string{"Graphql-Features", "Time-Zone", "X-Github-Api-Version"}

var errWrite = errors.New("this is not a write that this sandbox may do on GitHub: it can push its own branches with git, open a pull request from them " +
	"on an upstream (POST /repos/<upstream>/pulls), comment on its own pull requests there (POST /repos/<upstream>/issues/<number>/comments), " +
	"and edit or delete its own comments")

// The writes, as their paths read them.
type write int

const (
	none write = iota
	graph
	pull
	comment
	edit   // of a comment
	remove // of a comment
)

// writeOf says which write of the list a request is, and on which repo and which pull request or comment.
func writeOf(r *http.Request) (w write, repo, id string) {
	s := segments(r.URL)
	if len(s) == 1 && s[0] == "graphql" && r.Method == http.MethodPost {
		return graph, "", ""
	}
	if len(s) < 4 || s[0] != "repos" {
		return none, "", ""
	}
	repo = s[1] + "/" + s[2]
	switch rest := s[3:]; {
	case r.Method == http.MethodPost && len(rest) == 1 && rest[0] == "pulls":
		return pull, repo, ""
	case r.Method == http.MethodPost && len(rest) == 3 && rest[0] == "issues" && number.MatchString(rest[1]) && rest[2] == "comments":
		return comment, repo, rest[1]
	case len(rest) == 3 && rest[0] == "issues" && rest[1] == "comments" && number.MatchString(rest[2]):
		switch r.Method {
		case http.MethodPatch:
			return edit, repo, rest[2]
		case http.MethodDelete:
			return remove, repo, rest[2]
		}
	}
	return none, "", ""
}

func (g *rules) admitAPI(r *http.Request) error {
	proxy.KeepHeaders(r, func(name string) bool { return slices.Contains(passed, name) })
	r.URL.RawQuery = withoutLogin(r.URL.RawQuery)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if err := proxy.AdmitRead(r); err != nil {
			return err
		}
		if g.tied(r) {
			g.signAPI(r)
		}
		return nil
	}
	what, repo, id := writeOf(r)
	if what == none || what != graph && !g.upstream(repo) {
		return errWrite
	}
	if r.URL.RawQuery != "" {
		return errors.New("a write has nothing after the ? of its URL: put it in the body")
	}
	var own bool
	var err error
	switch what {
	case comment:
		if own, err = g.ownPull(r.Context(), repo, id); err == nil && !own {
			return errors.New("this sandbox comments only on the pull requests that its own account opened")
		}
	case edit, remove:
		if own, err = g.ownComment(r.Context(), repo, id); err == nil && !own {
			return errors.New("this sandbox edits and deletes only the comments of its own account")
		}
	}
	if err != nil {
		return err
	}
	if kind, _, wrong := mime.ParseMediaType(r.Header.Get("Content-Type")); what != remove && (wrong != nil || kind != "application/json") {
		return errors.New("a write to GitHub's API is JSON, and says so: Content-Type: application/json")
	}
	g.signAPI(r)
	return nil
}

// tied says whether a read gets the token: on a repo of the sandbox, where it tells nothing of other repos, and for the
// releases of a public repo, which tools look up. Any other read leaves without it, so only what is public answers.
func (g *rules) tied(r *http.Request) bool {
	s := segments(r.URL)
	switch {
	case s == nil:
		return false
	case len(s) == 0, len(s) == 1 && (s[0] == "user" || s[0] == "rate_limit"):
		return true
	case len(s) < 3 || s[0] != "repos":
		return false
	}
	repo := s[1] + "/" + s[2]
	if g.listed(repo) {
		return true
	}
	rest := s[3:]
	releases := len(rest) > 0 && (rest[0] == "releases" || rest[0] == "tags") ||
		len(rest) > 2 && rest[0] == "git" && slices.Contains([]string{"ref", "refs", "matching-refs"}, rest[1]) && rest[2] == "tags"
	if !releases || !repoName.MatchString(repo) {
		return false
	}
	public, _ := g.public(r.Context(), repo) // without an answer, it is read as anybody can
	return public
}

// fields reads a JSON object whose names are all known, each there once. What two readers could take in two ways is
// refused, in the objects it holds too: another case, a name written twice, bytes that are not UTF-8.
func fields(body []byte, known ...string) (map[string]jsontext.Value, error) {
	var all map[string]jsontext.Value
	if err := json.Unmarshal(body, &all); err != nil || all == nil {
		return nil, errors.New("this write is not one JSON object, with each name once")
	}
	for name := range all {
		if !slices.Contains(known, name) {
			return nil, fmt.Errorf("this sandbox does not send %q to GitHub there: only %s", name[:min(len(name), 40)], strings.Join(known, ", "))
		}
	}
	return all, nil
}

func text(v jsontext.Value) string {
	var s string
	if json.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

func (g *rules) judgeAPI(r *http.Request, body []byte) (string, error) {
	what, _, _ := writeOf(r)
	switch what {
	case graph:
		return g.judgeGraph(body)
	case pull:
		all, err := fields(body, "title", "head", "base", "body", "draft", "maintainer_can_modify")
		if err != nil {
			return "", err
		}
		if !g.ownHead(text(all["head"])) {
			return "", g.errHead()
		}
	case comment, edit:
		if _, err := fields(body, "body"); err != nil {
			return "", err
		}
	case remove:
		if len(body) > 0 {
			return "", errors.New("a deletion has no body")
		}
	default:
		return "", errWrite
	}
	return "", nil
}

// refusalAPI says why in GitHub's own words, which gh shows.
func refusalAPI(_ *http.Request, _ []byte, why string) (int, string, []byte) {
	b, err := json.Marshal(map[string]string{"message": why})
	if err != nil {
		return 0, "", nil
	}
	return http.StatusForbidden, "application/json; charset=utf-8", b
}

func (g *rules) errHead() error {
	return fmt.Errorf("a pull request comes from a branch of this sandbox: its head is %s:%s<branch>", g.Bot, g.Branches)
}
