package proxy_test

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Leynere/keyless-agent-vm/internal/identity/github"
	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

const token = "the-token-of-this-sandbox"

// run runs git without any setting of this machine.
func run(t *testing.T, dir string, env []string, input io.Reader, args ...string) (string, error) {
	t.Helper()
	c := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // the tests' own arguments
	c.Dir, c.Stdin = dir, input
	for _, one := range os.Environ() {
		if name, _, _ := strings.Cut(strings.ToUpper(one), "="); !strings.HasPrefix(name, "GIT_") && !strings.HasSuffix(name, "_PROXY") {
			c.Env = append(c.Env, one)
		}
	}
	c.Env = append(append(c.Env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com"), env...)
	var out, problem bytes.Buffer
	c.Stdout, c.Stderr = &out, &problem
	err := c.Run()
	return out.String() + problem.String(), err
}

// hub is a GitHub that knows git, and answers the rest with what it was asked.
type hub struct {
	t     *testing.T
	repos string
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(r.URL.Path, "/")
	if r.Host != "github.com" || len(parts) < 4 {
		_, _ = fmt.Fprintf(w, `{"asked":%q}`, r.Method+" "+r.URL.Path) //nolint:gosec // a test server that says what it was asked
		return
	}
	dir := filepath.Join(h.repos, parts[1], strings.TrimSuffix(parts[2], ".git"))
	command := strings.TrimPrefix(parts[len(parts)-1], "git-")
	if parts[3] == "info" {
		command = strings.TrimPrefix(r.URL.Query().Get("service"), "git-")
	}
	if _, password, _ := r.BasicAuth(); command == "receive-pack" && password != token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	env := []string{"GIT_PROTOCOL=" + r.Header.Get("Git-Protocol")}
	if parts[3] == "info" {
		w.Header().Set("Content-Type", "application/x-git-"+command+"-advertisement")
		out, err := run(h.t, dir, env, nil, command, "--stateless-rpc", "--advertise-refs", ".")
		if err != nil {
			h.t.Errorf("%s: %v %s", command, err, out)
		}
		service := "# service=git-" + command + "\n"
		_, _ = fmt.Fprintf(w, "%04x%s0000%s", len(service)+4, service, out) //nolint:gosec // what git answers, to git
		return
	}
	body := io.Reader(r.Body)
	if r.Header.Get("Content-Encoding") == "gzip" {
		body, _ = gzip.NewReader(r.Body)
	}
	w.Header().Set("Content-Type", "application/x-git-"+command+"-result")
	out, _ := run(h.t, dir, env, body, command, "--stateless-rpc", ".")
	_, _ = io.WriteString(w, out) //nolint:gosec // what git answers, to git
}

type work struct {
	t *testing.T
	proxy.Lab
	hub  *hub
	dir  string // a clone of the upstream
	envs []string
}

func newWork(t *testing.T, change func(*proxy.Config)) *work {
	t.Helper()
	h := &hub{t: t, repos: t.TempDir()}
	seed := t.TempDir()
	must := func(dir string, args ...string) {
		t.Helper()
		if out, err := run(t, dir, nil, nil, args...); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	must(seed, "init", "-q", "-b", "main")
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a test's content
	var text strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&text, "line %d %x\n", i, random.Uint64())
	}
	if err := os.WriteFile(filepath.Join(seed, "large.txt"), []byte(text.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	must(seed, "add", ".")
	must(seed, "commit", "-q", "-m", "Start")
	for _, repo := range []string{"owner/project", "the-bot/project"} {
		must(seed, "clone", "-q", "--bare", ".", filepath.Join(h.repos, filepath.FromSlash(repo)))
	}
	server := httptest.NewUnstartedServer(h)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	rules, err := github.Access{
		Bot: "the-bot", Token: func() string { return token }, Branches: "bot/dev-a1/",
		Upstreams: []github.Repo{{Name: "owner/project", ID: "R_up"}}, Forks: []github.Repo{{Name: "the-bot/project", ID: "R_fork"}}, Client: http.DefaultClient,
	}.Rules()
	if err != nil {
		t.Fatal(err)
	}
	w := &work{t: t, hub: h, dir: filepath.Join(t.TempDir(), "clone"), Lab: proxy.NewLab(t, server, func(c *proxy.Config) {
		c.Rules, c.MaxBody = rules, 20<<20
		if change != nil {
			change(c)
		}
	})}
	w.envs = w.Env()
	if runtime.GOOS == "windows" { // its other TLS library does not read the certificate's file
		w.envs = append(w.envs, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.sslBackend", "GIT_CONFIG_VALUE_0=openssl")
	}
	if out, err := run(t, "", w.envs, nil, "clone", "-q", "https://github.com/owner/project.git", w.dir); err != nil {
		t.Fatalf("a clone: %v %s\n%s", err, out, w.Log())
	}
	return w
}

func (w *work) git(args ...string) (string, error) {
	w.t.Helper()
	return run(w.t, w.dir, w.envs, nil, args...)
}

func (w *work) commit(name, content, message string) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, name), []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "."}, {"commit", "-q", "-m", message}} {
		if out, err := w.git(args...); err != nil {
			w.t.Fatal(out)
		}
	}
}

const fork = "https://github.com/the-bot/project.git"

// has gives the commit of a branch in the bot's fork, or nothing.
func (w *work) has(ref string) string {
	w.t.Helper()
	out, err := run(w.t, filepath.Join(w.hub.repos, "the-bot", "project"), nil, nil, "rev-parse", "--verify", "-q", ref)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func TestPush(t *testing.T) {
	w := newWork(t, nil)
	large, err := os.ReadFile(filepath.Join(w.dir, "large.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w.commit("large.txt", string(large)+"one more line\n", "A change against a file that the server has")
	head, _ := w.git("rev-parse", "HEAD")
	for i, args := range [][]string{{}, {"--force", "--thin"}, {"--atomic"}} {
		ref := fmt.Sprintf("refs/heads/bot/dev-a1/work-%d", i)
		if out, err := w.git(append(append([]string{"push"}, args...), fork, "HEAD:"+ref)...); err != nil || w.has(ref) != strings.TrimSpace(head) {
			t.Fatalf("a push %v: %v %s\n%s", args, err, out, w.Log())
		}
	}
	// Over a megabyte, git tries the server first and sends the rest in pieces.
	random := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // a test's content
	var text strings.Builder
	for range 200_000 {
		fmt.Fprintf(&text, "%x\n", random.Uint64())
	}
	w.commit("huge.txt", text.String(), "A large file")
	if out, err := w.git("push", fork, "HEAD:refs/heads/bot/dev-a1/large"); err != nil || w.has("refs/heads/bot/dev-a1/large") == "" {
		t.Errorf("a large push: %v %s", err, out)
	}
	if out, err := w.git("push", fork, "--delete", "bot/dev-a1/work-1"); err != nil || w.has("refs/heads/bot/dev-a1/work-1") != "" {
		t.Errorf("a deletion: %v %s", err, out)
	}
	main := w.has("refs/heads/main")
	for name, args := range map[string][]string{
		"to main":            {fork, "HEAD:refs/heads/main"},
		"to another branch":  {fork, "HEAD:refs/heads/bot/dev-b2/work"},
		"a tag":              {fork, "HEAD:refs/tags/v1"},
		"main deleted":       {fork, "--delete", "main"},
		"two, one not its":   {fork, "HEAD:refs/heads/bot/dev-a1/two", "HEAD:refs/heads/two"},
		"to the upstream":    {"https://github.com/owner/project.git", "HEAD:refs/heads/bot/dev-a1/work"},
		"with another login": {"https://x:attacker@github.com/somebody/project.git", "HEAD:refs/heads/bot/dev-a1/work"},
	} {
		if out, err := w.git(append([]string{"push"}, args...)...); err == nil {
			t.Errorf("%s passes: %s", name, out)
		} else if !strings.Contains(out, "this sandbox pushes only") {
			t.Errorf("%s: git does not say why: %s", name, out)
		}
	}
	if w.has("refs/heads/main") != main || w.has("refs/tags/v1")+w.has("refs/heads/two")+w.has("refs/heads/bot/dev-a1/two")+w.has("refs/heads/bot/dev-b2/work") != "" {
		t.Error("a refused push went through")
	}
	if out, err := w.git("push", "https://x:attacker@github.com/the-bot/project.git", "HEAD:refs/heads/bot/dev-a1/login"); err != nil {
		t.Errorf("a login of somebody else is not replaced: %s", out)
	}
	if out := w.Log(); !strings.Contains(out, `"asks":"push refs/heads/bot/dev-a1/large"`) || !strings.Contains(out, `"path":"/the-bot/project.git/git-receive-pack"`) || strings.Contains(out, token) || strings.Contains(out, "attacker") {
		t.Errorf("the log: %s", out)
	}
	if w.Stop() != nil {
		t.Error("the sandbox was stopped")
	}
}

func TestPushedValue(t *testing.T) {
	large := strings.Repeat("a line that git packs well\n", 3000)
	for name, c := range map[string]struct {
		where string
		push  func(w *work) string // makes the commits, and names the branch
	}{
		"in a file":            {"file", func(w *work) string { w.commit("a.txt", "see "+proxy.Value, "A"); return "x" }},
		"in a commit's text":   {"commit", func(w *work) string { w.commit("a.txt", "a", "For "+proxy.Value); return "x" }},
		"in a file's name":     {"file names", func(w *work) string { w.commit(proxy.Value+".txt", "a", "A"); return "x" }},
		"in the branch's name": {"branch names", func(w *work) string { w.commit("a.txt", "a", "A"); return proxy.Value }},
		"in an older commit":   {"file", func(w *work) string { w.commit("a.txt", proxy.Value, "A"); w.commit("a.txt", "a", "B"); return "x" }},
		"in a change against a file": {"file", func(w *work) string {
			w.commit("a.txt", large, "A")
			w.commit("a.txt", large+proxy.Value+"\n"+large, "B")
			return "x"
		}},
		"in base64": {"file", func(w *work) string {
			w.commit("a.txt", base64.StdEncoding.EncodeToString([]byte("home: "+proxy.Value)), "A")
			return "x"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWork(t, nil)
			ref := "refs/heads/bot/dev-a1/" + c.push(w)
			out, err := w.git("push", fork, "HEAD:"+ref)
			found := w.Stop()
			if err == nil || found == nil || found.Where != c.where || w.has(ref) != "" {
				t.Errorf("%v %v %s", err, found, out)
			}
			if !strings.Contains(out, "a forbidden value was found") || strings.Contains(out, "list_line") {
				t.Errorf("git says: %s", out)
			}
			if strings.Contains(w.Log(), proxy.Value) {
				t.Errorf("the log: %s", w.Log())
			}
			if status, _ := w.Send("GET", "https://api.github.com/user", ""); status == http.StatusOK {
				t.Errorf("the sandbox is not stopped: %d", status)
			}
		})
	}
}

// A push that is refused before it is checked: nothing of it is in the log.
func TestPushNotRead(t *testing.T) {
	w := newWork(t, nil)
	for _, asked := range []string{"push-options", "push-options=", "push-cert=", "object-format="} {
		text := strings.Repeat("1", 40) + " " + strings.Repeat("2", 40) + " refs/heads/bot/dev-a1/x\x00report-status " + asked + proxy.Value
		status, _ := w.Send("POST", fork+"/git-receive-pack", fmt.Sprintf("%04x%s0000PACK", len(text)+4, text), "Content-Type", "application/x-git-receive-pack-request")
		if status != http.StatusForbidden {
			t.Errorf("%s: %d", asked, status)
		}
	}
	if out := w.Log(); strings.Contains(out, proxy.Value) || strings.Count(out, "not supported here: ") != 4 {
		t.Errorf("the log: %s", out)
	}
}

func TestPushedBinary(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		w := newWork(t, func(c *proxy.Config) { c.Unreadable = allowed })
		w.commit("a.png", "\x89PNG\x00\x01\x02", "A picture")
		if out, err := w.git("push", fork, "HEAD:refs/heads/bot/dev-a1/x"); (err == nil) != allowed || w.Stop() != nil || !allowed && !strings.Contains(out, "cannot be checked") {
			t.Errorf("allowed %t: %v %s", allowed, err, out)
		}
	}
	w := newWork(t, func(c *proxy.Config) { c.Unreadable = true })
	w.commit("a.png", "\x89PNG\x00"+proxy.Value, "A picture")
	if _, err := w.git("push", fork, "HEAD:refs/heads/bot/dev-a1/x"); err == nil || w.Stop() == nil {
		t.Error("a value in a picture that is allowed passes")
	}
}

func TestAPIThroughProxy(t *testing.T) {
	w := newWork(t, nil)
	kind := []string{"Content-Type", "application/json"}
	if status, body := w.Send("POST", "https://api.github.com/repos/owner/project/pulls", `{"title":"A","head":"the-bot:bot/dev-a1/x","base":"main"}`, kind...); status != 200 {
		t.Errorf("a pull request: %d %s", status, body)
	}
	if status, body := w.Send("POST", "https://api.github.com/graphql", `{"query":"mutation { mergePullRequest(input: {}) { x } }"}`, kind...); status != 403 || !strings.HasPrefix(body, `{"message":"keyless-agent-vm: `) {
		t.Errorf("a merge: %d %s", status, body)
	}
	if status, _ := w.Send("POST", "https://api.github.com/repos/owner/project/pulls", "", kind...); status != 403 {
		t.Errorf("a write without a body: %d", status)
	}
	if status, _ := w.Send("POST", "https://api.github.com/repos/owner/project/pulls", "\x1f\x8b", append(kind, "Content-Encoding", "gzip")...); status != 403 {
		t.Errorf("a write that is not compressed as it says: %d", status)
	}
	loose := newWork(t, func(c *proxy.Config) { c.Unreadable = true })
	if status, _ := loose.Send("POST", "https://api.github.com/repos/owner/project/pulls", "\x1f\x8b", append(kind, "Content-Encoding", "gzip")...); status != 403 || !strings.Contains(loose.Log(), "compressed") {
		t.Errorf("the same where what cannot be read is allowed: %d %s", status, loose.Log())
	}
	if status, _ := w.Send("GET", "http://api.github.com/user", ""); status != 403 {
		t.Errorf("the token over plain HTTP: %d", status)
	}
	if out := w.Log(); !strings.Contains(out, `"asks":"mutation mergePullRequest"`) {
		t.Errorf("the log: %s", out)
	}
	if status, _ := w.Send("POST", "https://api.github.com/graphql", `{"query":"{ viewer { login } } # \u007a`+proxy.Value[1:]+`"}`, kind...); status == 200 || w.Stop() == nil {
		t.Errorf("a value in a query: %d", status)
	}
}
