package claudecode

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Logout has Anthropic revoke the login and those before it, checks that they are refused, and only then forgets them. For
// destroy, once the VM and its proxy are stopped. It tries them all, and can be called again.
func (l *Login) Logout(ctx context.Context) error {
	next, err := l.alone(ctx) // a renewal at the same moment would make a login that nothing revokes
	if err != nil {
		return err
	}
	defer next()
	l.mu.Lock()
	defer l.mu.Unlock()
	var errs []error
	var left []grant
	for i := range l.held.Past {
		if err := l.revoke(ctx, &l.held.Past[i]); err != nil {
			errs, left = append(errs, err), append(left, l.held.Past[i])
		}
	}
	l.held.Past = left
	if l.held.Access != "" {
		errs = append(errs, l.revoke(ctx, &l.held.grant))
	}
	if l.held.Lost {
		errs = append(errs, errors.New("a sign-in to Claude was cut before its answer came, so a login that is not held here may still work: "+onlyThere))
	}
	if err := errors.Join(errs...); err != nil {
		return errors.Join(err, l.save())
	}
	if err := l.store.Delete(); err != nil {
		return err
	}
	l.held, l.open = secrets{}, false
	return nil
}

const onlyThere = "only claude.ai can show it and remove it"

func (l *Login) revoke(ctx context.Context, g *grant) error {
	if g.Cut { // when it can still be renewed, no other login was given
		status, body, err := l.renew(ctx, g)
		if err != nil {
			return err
		}
		if g.Cut && !dead(status, body) {
			return fmt.Errorf("the Claude login is kept, since Anthropic does not say whether it can still be renewed (%d%s): run this again", status, reason(body))
		}
	}
	said, why := 0, "" // what Anthropic answers to a second logout is not known, so only the checks below decide
	for _, t := range [][2]string{{"refresh_token", g.Refresh}, {"access_token", g.Access}} {
		if t[1] == "" {
			continue
		}
		status, body, err := l.post(ctx, revokePath, map[string]string{"client_id": g.Client, "token": t[1], "token_type_hint": t[0]})
		if err != nil {
			return err
		}
		if t[0] == "refresh_token" && worked(status) {
			g.Revoked = true
		}
		if status > said {
			said, why = status, reason(body)
		}
	}
	still := func(what string, status int) error {
		return fmt.Errorf("the Claude login may still work, so it is kept (logout: %d%s, %s: %d): run this again, or revoke it on claude.ai", said, why, what, status)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+apiHost+"/v1/models?limit=1", nil)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+g.Access)
	r.Header.Set("Anthropic-Version", "2023-06-01")
	status, _, err := l.do(r)
	if err != nil {
		return err
	}
	if status != http.StatusUnauthorized {
		return still("a call with it", status)
	}
	if g.Refresh == "" {
		return nil
	}
	// An access token that has expired is refused too: only a renewal tells whether the login is.
	status, body, err := l.renew(ctx, g)
	switch {
	case err != nil:
		return err
	case !dead(status, body):
		return still("a renewal", status)
	case g.Cut:
		return errors.New("a renewal of the Claude login was cut before its answer came, so a newer login may still work: " + onlyThere)
	}
	return nil
}

// dead says whether an answer to a renewal means that the login no longer works.
func dead(status int, body []byte) bool {
	return denied(status) && strings.Contains(string(body), "invalid_grant")
}

// renew asks for another login, and keeps it when there is one. As for the sandbox's renewals, the store knows of it before
// Anthropic does, unless it is only to check a logout: no answer then means no doubt.
func (l *Login) renew(ctx context.Context, g *grant) (int, []byte, error) {
	before := g.Cut
	g.Cut = before || !g.Revoked
	if err := l.save(); err != nil {
		g.Cut = before
		return 0, nil, err
	}
	status, body, err := l.post(ctx, tokenPath, map[string]string{"grant_type": "refresh_token", "client_id": g.Client, "refresh_token": g.Refresh})
	if err != nil {
		return 0, nil, err
	}
	switch {
	case denied(status):
		g.Cut = before
	case worked(status): // so it was not revoked, whatever Anthropic said
		g.Cut, g.Revoked = true, false
		if all, err := object(body); err == nil && text(all["access_token"]) != "" {
			g.Access, g.Cut = text(all["access_token"]), false
			if refresh := text(all["refresh_token"]); refresh != "" {
				g.Refresh = refresh
			}
		}
	}
	return status, body, l.save()
}

var word = regexp.MustCompile(`^[a-z_]{1,40}$`)

// reason is the kind of error that an answer names, which holds no login.
func reason(body []byte) string {
	var said struct {
		Error jsontext.Value `json:"error"`
	}
	if json.Unmarshal(body, &said) != nil {
		return ""
	}
	name := text(said.Error)
	if all, err := object(said.Error); err == nil {
		name = text(all["type"])
	}
	if !word.MatchString(name) {
		return ""
	}
	return " " + name
}

func (l *Login) post(ctx context.Context, path string, fields map[string]string) (int, []byte, error) {
	b, err := json.Marshal(fields, json.Deterministic(true))
	if err != nil {
		return 0, nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tokenHost+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	return l.do(r)
}

var errNoAnswer = errors.New("the logout got no answer from Anthropic: try again")

func (l *Login) do(r *http.Request) (int, []byte, error) {
	a, err := l.client.Do(r)
	if err != nil {
		return 0, nil, errNoAnswer
	}
	defer a.Body.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(a.Body, maxAnswer))
	if err != nil {
		return 0, nil, errNoAnswer
	}
	return a.StatusCode, b, nil
}
