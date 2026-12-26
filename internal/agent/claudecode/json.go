package claudecode

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"strings"
)

// object reads a JSON object in the only way that it can be read: a name given twice, at any depth, is refused, since
// Anthropic could take the other one.
func object(body []byte) (map[string]jsontext.Value, error) {
	var all map[string]jsontext.Value
	if err := json.Unmarshal(body, &all); err != nil || all == nil {
		return nil, errors.New("this body is not one JSON object, with each name once")
	}
	return all, nil
}

// kind says what a body looks like, for the log, and nothing of what it holds.
func kind(body []byte) string {
	v := jsontext.Value(bytes.TrimSpace(body))
	if !v.IsValid(jsontext.AllowDuplicateNames(true)) {
		return "not JSON"
	}
	return "JSON, " + v.Kind().String()
}

func text(v jsontext.Value) string {
	var s string
	if json.Unmarshal(v, &s) != nil {
		return ""
	}
	return s
}

var errJSON = errors.New("not one JSON value, with each name once")

// edit gives each text of a JSON value to change, decoded, with the name it is under: the nearest one for those of an array,
// and none for a name itself, which stays as it is. All the rest is kept, numbers as they are written.
func edit(body []byte, change func(name, value string) (string, error)) ([]byte, error) {
	from := jsontext.NewDecoder(bytes.NewReader(body))
	var out bytes.Buffer
	to := jsontext.NewEncoder(&out)
	under := []string{""} // by depth
	for {
		token, err := from.ReadToken()
		if err != nil {
			return nil, errJSON
		}
		kind, depth := token.Kind(), from.StackDepth()
		switch kind {
		case '{', '[':
			name := under[depth-1]
			under = append(under[:depth], name)
		case '"':
			in, count := from.StackIndex(depth)
			value := token.String()
			if in == '{' && count%2 == 1 {
				under[depth] = value
				if _, err := change("", value); err != nil {
					return nil, err
				}
				break
			}
			changed, err := change(under[depth], value)
			if err != nil {
				return nil, err
			}
			if changed != value {
				token = jsontext.String(changed)
			}
		}
		if err := to.WriteToken(token); err != nil {
			return nil, errJSON
		}
		if from.StackDepth() == 0 {
			break
		}
	}
	if _, err := from.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errJSON
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// each reads the texts of a JSON value, names included.
func each(body []byte, read func(name, value string) error) error {
	_, err := edit(body, func(name, value string) (string, error) { return value, read(name, value) })
	return err
}

var encoded = regexp.MustCompile(`^[\w+/-]{16,}={0,2}$`)

// unwrap decodes a text that is JSON in base64, as remote control's work gives its secrets, and says how to write it again.
func unwrap(s string) (inner []byte, wrap func([]byte) string, ok bool) {
	if !encoded.MatchString(s) {
		return nil, nil, false
	}
	bare := strings.TrimRight(s, "=")
	code := base64.RawURLEncoding
	if strings.ContainsAny(bare, "+/") {
		code = base64.RawStdEncoding
	}
	inner, err := code.DecodeString(bare)
	if err != nil || len(inner) == 0 || !jsontext.Value(inner).IsValid(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)) { // edit refuses those
		return nil, nil, false
	}
	if kind := jsontext.Value(inner).Kind(); kind != '{' && kind != '[' {
		return nil, nil, false
	}
	return inner, func(b []byte) string {
		// Spaces after the JSON, so that no reader misses a padding or stumbles on one.
		return code.EncodeToString(append(b, strings.Repeat(" ", (3-len(b)%3)%3)...))
	}, true
}
