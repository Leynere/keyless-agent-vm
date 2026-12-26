package claudecode

import (
	"encoding/base64"
	jsonv1 "encoding/json"
	"strings"
	"testing"
)

// holds says whether another reader of JSON, which takes the last of two names and any case, finds a text under a name.
func holds(v any, name string, is func(any) bool) bool {
	switch v := v.(type) {
	case map[string]any:
		for n, one := range v {
			if strings.EqualFold(n, name) && is(one) || holds(one, name, is) {
				return true
			}
		}
	case []any:
		for _, one := range v {
			if holds(one, name, is) {
				return true
			}
		}
	}
	return false
}

func FuzzBody(f *testing.F) {
	for _, s := range []string{
		`{"mcp_servers":[{"url":"x"}]}`, `{"mcp\u005fservers":[],"tools":[{"type":"web_search_1"}]}`, `{"environment_id":"\u0065nv_01other0000000000000"}`,
		`{"a":[{"environment_id":"` + noEnv + `"}],"session_id":"` + noSes + `"}`, `{"grant_type":"refresh_token","refresh_token":"x"}`, `{"a":1,"a":2}`,
		`{"title":"` + myEnv + `","bridge":{"environment_id":null}}`, `{"bridge":{"environment_id":"` + myEnv + `"}}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		b := newBox(t)
		var read any
		_ = jsonv1.Unmarshal([]byte(body), &read)
		if r := b.send("POST", api+"/v1/messages", body, b.mine()...); r.refused == nil {
			top, _ := read.(map[string]any)
			for name, v := range top {
				if all, _ := v.([]any); strings.EqualFold(name, "mcp_servers") && (len(all) > 0 || v != nil && all == nil) {
					t.Errorf("%q passes", body)
				}
			}
		}
		if r := b.send("POST", api+bridge, body, b.mine()...); r.refused == nil {
			if holds(read, "environment_id", func(v any) bool { s, _ := v.(string); return s != "" && s != myEnv }) {
				t.Errorf("%q passes", body)
			}
			if holds(read, "session_id", func(v any) bool { return v == noSes }) {
				t.Errorf("%q passes", body)
			}
		}
		if r := b.send("POST", api+sessions, body, b.mine()...); r.refused == nil {
			top, _ := read.(map[string]any)
			if in, _ := top["bridge"].(map[string]any); in["environment_id"] != myEnv {
				t.Errorf("%q makes a session elsewhere", body)
			}
		}
		if r := b.send("POST", tokens, body); r.refused == nil {
			t.Errorf("%q passes, with no login of ours", body)
		}
	})
}

func FuzzAnswer(f *testing.F) {
	for _, s := range []string{`{"environment_secret":"KEY"}`, `{"secret":"` + base64.StdEncoding.EncodeToString([]byte(`{"token":"KEY"}`)) + `","data":{"id":"cse_1"}}`, `{"x":["a KEY, SES"]}`, `KEY`, `{"access_token":"KEY","refresh_token":"SES"}`} {
		f.Add(s, 200)
	}
	f.Add(`SES`, 500)
	f.Fuzz(func(t *testing.T, body string, status int) {
		if status < 200 || status > 599 {
			return
		}
		body = strings.NewReplacer("KEY", realKey, "SES", realSes, "RRR", realLogin).Replace(body)
		for _, to := range []string{"/v1/environments/" + myEnv + "/work/poll", "/api/oauth/profile", tokenPath} {
			b := newBox(t)
			b.says(status, body)
			var r result
			if to == tokenPath {
				r = b.send("POST", tokens, renewal(b.login.held.RefreshGiven[0]))
			} else {
				r = b.send("GET", api+to, "", b.key()...)
			}
			if r.refused != nil {
				t.Fatal(r.refused)
			}
			secrets := []string{realKey, realLogin}
			if to != "/api/oauth/profile" {
				secrets = append(secrets, realSes)
			}
			var read any
			_ = jsonv1.Unmarshal([]byte(r.answer), &read)
			for _, s := range secrets {
				if strings.Contains(r.answer, s) || deepHolds(read, s) {
					t.Errorf("%s: %q gives %q", to, body, r.answer)
				}
			}
		}
	})
}

func deepHolds(v any, s string) bool {
	switch v := v.(type) {
	case string:
		return strings.Contains(v, s)
	case map[string]any:
		for n, one := range v {
			if strings.Contains(n, s) || deepHolds(one, s) {
				return true
			}
		}
	case []any:
		for _, one := range v {
			if deepHolds(one, s) {
				return true
			}
		}
	}
	return false
}
