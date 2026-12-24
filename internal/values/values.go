// Package values looks for the forbidden values, the identifiers of my infrastructure, in what leaves a sandbox
// (docs/plan.md, "The proxy"). It catches mistakes and simple hiding, not a value encoded on purpose. No error of this
// package holds a value.
package values

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const shortest = 4 // characters of a value: a shorter one would be found everywhere

// List is the forbidden-values list. My git hook reads the same file: the format is the same on both sides.
type List struct {
	entries []entry
	length  int // of the shortest value, in bytes
}

type entry struct {
	line     int
	value    []byte // in lower case
	services []string
}

var services = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(,[a-z0-9][a-z0-9.-]*)*$`)

// Parse reads the list: on each line a value, then maybe a tab and the services it identifies (value<TAB>svc1,svc2). A
// list with a line that cannot be read is refused whole, since a value it holds would not be looked for.
func Parse(r io.Reader) (*List, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return nil, errors.New("the forbidden-values list is not UTF-8 text")
	}
	l := List{length: len(b)}
	for i, line := range strings.Split(strings.TrimPrefix(string(b), "\ufeff"), "\n") {
		line = strings.Trim(strings.TrimSuffix(line, "\r"), " ")
		if line == "" || line[0] == '#' {
			continue
		}
		value, names, named := strings.Cut(line, "\t")
		switch {
		case value == "" || strings.ContainsAny(value, "# \r\v\f\u0085\u00a0"), named && !services.MatchString(names):
			return nil, fmt.Errorf("the forbidden-values list, line %d: a value alone, or a value, one tab and services", i+1)
		case utf8.RuneCountInString(value) < shortest:
			return nil, fmt.Errorf("the forbidden-values list, line %d: shorter than %d characters, it would block too much", i+1, shortest)
		}
		e := entry{line: i + 1, value: lower([]byte(value))}
		if named {
			e.services = strings.Split(names, ",")
		}
		l.entries = append(l.entries, e)
		l.length = min(l.length, len(value))
	}
	if len(l.entries) == 0 {
		return nil, errors.New("the forbidden-values list holds no value")
	}
	return &l, nil
}

// lower gives the spelling that values are compared in.
func lower(b []byte) []byte { return bytes.ToLower(b) }

// Found says that a forbidden value was there. Its message is for the sandbox, which must not learn which value: the log on
// my side takes Line and Where.
type Found struct {
	Line  int    // of the list
	Where string // the part of the request
}

func (*Found) Error() string { return "a forbidden value was found in this request" }

// Unreadable says that the content could not be checked.
type Unreadable struct{ Why string }

func (e *Unreadable) Error() string {
	return "this upload cannot be checked against the forbidden values: " + e.Why
}

// Check looks for the values in a part of a request, whatever their case, also under URL encoding, JSON escapes and
// base64. A value is not looked for when its entry names one of the services the request goes to. For a service where what
// is written can become public, such as GitHub, the caller names none.
func (l *List) Check(where string, content []byte, to ...string) error {
	if line := l.find(content, to, 0); line > 0 {
		return &Found{line, where}
	}
	return nil
}

const layers = 3 // encodings one inside another

func (l *List) find(b []byte, to []string, layer int) int {
	low := lower(b)
	for _, e := range l.entries {
		if bytes.Contains(low, e.value) && !slices.ContainsFunc(to, func(s string) bool { return slices.Contains(e.services, s) }) {
			return e.line
		}
	}
	if layer == layers {
		return 0
	}
	for _, decode := range []func([]byte) []byte{unpercent, unescape, unwide} {
		if plain := decode(b); plain != nil {
			if line := l.find(plain, to, layer+1); line > 0 {
				return line
			}
		}
	}
	line := 0
	unbase64(b, l.length*4/3, func(plain []byte) bool { // three bytes make four characters
		line = l.find(plain, to, layer+1)
		return line > 0
	})
	return line
}

// Body checks the body of a request once decompressed as its Content-Encoding says. One that is not text could hide a
// value: it is refused as Unreadable, unless allow says that this sandbox may send it (network.unreadable), and looked
// through all the same.
func (l *List) Body(encoding string, body []byte, limit int64, allow bool, to ...string) error {
	plain, err := decompress(encoding, body, limit)
	if err == nil && (!utf8.Valid(plain) || bytes.IndexByte(plain, 0) >= 0) {
		err = &Unreadable{"it is not text"}
	}
	for _, b := range [][]byte{body, plain} {
		if err := l.Check("body", b, to...); err != nil {
			return err
		}
	}
	if allow {
		return nil
	}
	return err
}
