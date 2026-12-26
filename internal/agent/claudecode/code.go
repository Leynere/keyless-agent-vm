package claudecode

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"
)

// Code is what one sign-in of the sandbox's owner gave. Whoever has the code and the verifier gets the login, from anywhere, so
// neither enters the sandbox: Claude Code sends Given, and the proxy puts the others in its place.
type Code struct {
	Given    string `json:"given"`
	Real     string `json:"real"`
	State    string `json:"state"` // what the page gives after the code
	Verifier string `json:"verifier"`

	used bool
}

// Typed is what Claude Code is given at its prompt: it takes no code without a # and something after it, and sends only what
// comes before it (docs/adr/0002-agents.md).
func (c Code) Typed() string { return c.Given + "#" + mark }

// NewLink gives the link of a sign-in, made here: the one that the sandbox writes would be for whoever holds its verifier. It
// has the form of Claude Code's own, with nothing else than the verifier's S256 challenge (docs/adr/0002-agents.md).
func NewLink() (link, verifier string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // it never fails
	verifier = base64.RawURLEncoding.EncodeToString(b)
	challenge := sha256.Sum256([]byte(verifier))
	return "https://claude.ai/oauth/authorize?z-" + base64.RawURLEncoding.EncodeToString(challenge[:]), verifier
}

var code = regexp.MustCompile(`^([A-Za-z0-9_.~-]{10,500})#([A-Za-z0-9_.~-]{10,500})$`)

// ReadCode reads what the page of a sign-in gives, alone in a text.
func ReadCode(text, verifier string) (Code, bool) {
	parts := code.FindStringSubmatch(strings.TrimSpace(strings.TrimPrefix(text, "\ufeff")))
	if parts == nil {
		return Code{}, false
	}
	return Code{Given: mark + rand.Text(), Real: parts[1], State: parts[2], Verifier: verifier}, true
}
