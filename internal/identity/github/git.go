package github

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/Leynere/keyless-agent-vm/internal/gitpush"
	"github.com/Leynere/keyless-agent-vm/internal/proxy"
)

const (
	fetch = "git-upload-pack"
	push  = "git-receive-pack"
)

// gitPath reads the path of one of git's requests: the repo, and what is asked.
func gitPath(r *http.Request) (repo, asked string) {
	s := segments(r.URL)
	if len(s) < 3 {
		return "", ""
	}
	name := s[1]
	if n := len(name) - len(".git"); n > 0 && strings.EqualFold(name[n:], ".git") {
		name = name[:n]
	}
	return s[0] + "/" + name, strings.Join(s[2:], "/")
}

func (g *rules) admitGit(r *http.Request) error {
	proxy.KeepHeaders(r, func(string) bool { return false })
	r.URL.RawQuery = withoutLogin(r.URL.RawQuery)
	repo, asked := gitPath(r)
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		if err := proxy.AdmitRead(r); err != nil {
			return err
		}
		switch {
		case asked == "info/refs" && r.URL.RawQuery == "service="+push:
			if !g.fork(repo) {
				return g.errPush()
			}
			r.Header.Del("Accept-Encoding") // answerPush reads the answer
			r.Header.Del("Git-Protocol")    // a push has one version
			g.signGit(r)
		case asked == "info/refs" && r.URL.RawQuery == "service="+fetch && g.listed(repo):
			g.signGit(r)
		}
		return nil // a page of the site is read as anybody can
	case r.Method == http.MethodPost && asked == fetch && r.URL.RawQuery == "" && err == nil && kind == "application/x-"+fetch+"-request":
		if g.listed(repo) {
			g.signGit(r)
		}
		return nil
	case r.Method == http.MethodPost && asked == push && r.URL.RawQuery == "" && err == nil && kind == "application/x-"+push+"-request":
		if !g.fork(repo) {
			return g.errPush()
		}
		if len(r.Header["Content-Encoding"]) > 0 {
			return errors.New("git does not compress what it pushes a second time")
		}
		g.signGit(r)
		return nil
	case strings.HasPrefix(asked, "info/lfs"):
		return errors.New("git's large files (LFS) cannot be sent from this sandbox")
	}
	return errors.New("only git's fetch and push write to github.com: use the API for the rest")
}

func (g *rules) errPush() error {
	names := make([]string, len(g.Forks))
	for i, f := range g.Forks {
		names[i] = f.Name
	}
	return fmt.Errorf("this sandbox pushes only to its account's forks: %s", strings.Join(names, ", "))
}

// unpack gives what a push holds: the names of its branches, then each object.
func unpack(r *http.Request) proxy.Unpack {
	if _, asked := gitPath(r); asked != push {
		return nil // a fetch is text
	}
	return func(body []byte, limit int64, each func(string, []byte) error) error {
		p, err := gitpush.Read(body)
		if err != nil {
			return err
		}
		if err := each("branch names", bytes.ReplaceAll(p.Head, []byte{0}, []byte{'\n'})); err != nil {
			return err
		}
		return p.Objects(limit, each)
	}
}

// judgePush refuses a push that changes anything but this sandbox's own branches.
func (g *rules) judgePush(r *http.Request, body []byte) (string, error) {
	if _, asked := gitPath(r); asked != push {
		return "", nil
	}
	p, err := gitpush.Read(body)
	if err != nil {
		return "", err
	}
	var asks []string
	for i, c := range p.Commands {
		if name, ok := strings.CutPrefix(c.Ref, "refs/heads/"); !ok || !g.ownBranch(name) {
			return strings.Join(asks, ", "), fmt.Errorf("this sandbox pushes only branches named %s<branch>, and no tag: git push <fork> HEAD:refs/heads/%s<branch>", g.Branches, g.Branches)
		}
		verb := "push "
		if c.New == gitpush.None {
			verb = "delete "
		}
		if i < 10 {
			asks = append(asks, verb+c.Ref[:min(len(c.Ref), 100)])
		}
	}
	if more := len(p.Commands) - len(asks); more > 0 {
		asks = append(asks, strconv.Itoa(more)+" more")
	}
	return strings.Join(asks, ", "), nil
}

// refusalGit says why a push is refused as a git server does: git shows nothing of any other answer.
func refusalGit(r *http.Request, body []byte, why string) (int, string, []byte) {
	if _, asked := gitPath(r); asked != push {
		return 0, "", nil
	}
	p, err := gitpush.Read(body)
	if err != nil {
		return 0, "", nil
	}
	report := p.Refusal(why)
	if report == nil {
		return 0, "", nil
	}
	return http.StatusOK, "application/x-" + push + "-result", report
}

// answerPush changes GitHub's first answer to a push, so that git sends everything it pushes whole.
func answerPush(answer *http.Response) error {
	r := answer.Request
	if _, asked := gitPath(r); asked != "info/refs" || r.URL.RawQuery != "service="+push || r.Method != http.MethodGet || answer.StatusCode != http.StatusOK {
		return nil
	}
	from := bufio.NewReaderSize(answer.Body, 70<<10) // two short lines, and one of 64 KB at most
	start, err := from.Peek(4 + len("# service="+push+"\n") + 4 + 4)
	if err == nil {
		var size uint64
		if size, err = strconv.ParseUint(string(start[len(start)-4:]), 16, 16); err == nil {
			start, err = from.Peek(len(start) - 4 + int(size))
		}
	}
	if err != nil || answer.Header.Get("Content-Encoding") != "" {
		return errors.New("the server's answer to a push is not git's")
	}
	changed, read, err := gitpush.WithoutThin(start)
	if err != nil {
		return err
	}
	if _, err := from.Discard(read); err != nil {
		return err
	}
	answer.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(changed), from), answer.Body}
	if answer.ContentLength >= 0 {
		answer.ContentLength += int64(len(changed) - read)
		answer.Header.Set("Content-Length", strconv.FormatInt(answer.ContentLength, 10))
	}
	return nil
}
