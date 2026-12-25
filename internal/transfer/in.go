package transfer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// credentials are the secrets that are easy to know by their form. A file without them can still hold one: cp's user is
// the one who knows, and this only catches the wrong file. Each pattern matches within overlap bytes.
var credentials = []struct {
	what string
	form *regexp.Regexp
}{
	// The long form is the one of the tokens that hold a JWT, with dots, hyphens and underscores:
	// https://github.blog/changelog/2026-05-15-github-app-installation-tokens-per-request-override-header
	{"a GitHub token", regexp.MustCompile(`gh[opsur]_([A-Za-z0-9]{20}|[A-Za-z0-9._-]{36})|github_pat_[A-Za-z0-9_]{20}`)},
	// https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/ ; the older ones have no form.
	{"a Cloudflare token", regexp.MustCompile(`cf(k|ut|at|ast)_[A-Za-z0-9]{40}`)},
	{"an Anthropic key or token", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20}`)},
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY|AGE-SECRET-KEY-|PuTTY-User-Key-File-`)},
}

const overlap = 128

// In refuses a file that looks like a credential, before it is copied into a sandbox: the agent can read all it holds.
func In(r io.Reader) error {
	buffer := make([]byte, 0, 64<<10)
	for {
		n, err := io.ReadFull(r, buffer[len(buffer):cap(buffer)])
		// Without its zeros, a text in UTF-16, which Windows' tools write, reads like the others.
		text := bytes.ReplaceAll(buffer[:len(buffer)+n], []byte{0}, nil)
		for _, c := range credentials {
			if c.form.Match(text) {
				return fmt.Errorf("the file holds what looks like %s: nothing secret goes into a sandbox", c.what)
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// The end is read again with what follows: a secret can be cut in two.
		buffer = buffer[:copy(buffer[:overlap], text[max(0, len(text)-overlap):])]
	}
}
