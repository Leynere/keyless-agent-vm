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
	length  int  // of the shortest value, in bytes
	accents bool // some value is not plain ASCII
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
		l.accents = l.accents || len(value) != utf8.RuneCountInString(value)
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
	_, err := l.check(where, content, to, nil)
	return err
}

// check also says whether the content holds, in base64, a file that cannot be read.
func (l *List) check(where string, content []byte, to []string, shared *Effort) (packed bool, err error) {
	s := search{List: l, to: to, left: effort(len(content))}
	if shared != nil {
		s.left = min(s.left, shared.left)
	}
	before := s.left
	s.find(content, 0)
	if shared != nil {
		if shared.left -= before - s.left; s.left < 0 && s.found == 0 && shared.left < 0 {
			return s.packed, errLong
		}
	}
	switch {
	case s.found > 0:
		return s.packed, &Found{s.found, where}
	case s.left < 0:
		return s.packed, errTangled
	}
	return s.packed, nil
}

// Holds says whether a text holds a value, whatever it is sent to, or cannot be read whole: for the log. It always looks to
// the end, so the time it takes tells the sandbox nothing.
func (l *List) Holds(text string) bool {
	s := search{List: l, all: true, left: effort(len(text))}
	s.find([]byte(text), 0)
	return s.found > 0 || s.left < 0
}

const layers = 3 // encodings one inside another

// errTangled refuses what is made to keep a processor busy. No setting allows it: the values were not looked for everywhere.
var errTangled = errors.New("this request has too many encodings one inside another to be checked against the forbidden values")

// effort is how many bytes may be read, decoded ones included, to check a content. Code and archives take up to 25 times
// their size.
func effort[T int | int64](size T) int { return 1<<20 + 50*int(size) }

// Effort is what may be read, decoded bytes included, to check all the parts of one content.
type Effort struct{ left int }

// Effort gives what checking a content of some size, with all its parts, may take.
func (*List) Effort(size int64) *Effort { return &Effort{effort(size)} }

var errLong = errors.New("this takes too long to be checked against the forbidden values: send less at a time")

type search struct {
	*List
	to     []string
	all    bool // go on after the first value
	left   int  // of the effort
	found  int  // the line of a value, or 0
	packed bool // a file that cannot be read was there, in base64
}

func (s *search) over() bool { return s.left < 0 || s.found > 0 && !s.all }

func (s *search) match(b []byte) {
	low := lower(b)
	for _, e := range s.entries {
		if bytes.Contains(low, e.value) && !slices.ContainsFunc(s.to, func(to string) bool { return slices.Contains(e.services, to) }) {
			s.found = e.line
			if !s.all {
				return
			}
		}
	}
}

// find looks through b and what it holds encoded. Where b can be read, encodings are followed one inside another. The rest,
// such as an archive or base64 read from the wrong place, is noise: nearly every decoder finds something to do there and none
// of it means anything. One encoding is followed in the noise of a content itself, and none in what was decoded from it.
func (s *search) find(b []byte, layer int) {
	s.look(b)
	if layer == layers || s.over() {
		return
	}
	texts := readable(b, min(8, s.length))
	if layer == 0 && (len(texts) != 1 || len(texts[0]) != len(b)) {
		s.decode(b, s.look)
	}
	for _, text := range texts {
		s.decode(text, func(plain []byte) { s.find(plain, layer+1) })
	}
}

func (s *search) look(b []byte) {
	if s.left -= len(b); s.over() {
		return
	}
	s.match(b)
	if s.accents && !s.over() {
		if plain := latin(b); plain != nil {
			s.match(plain)
		}
	}
}

func (s *search) decode(b []byte, each func([]byte)) {
	for _, decode := range []func([]byte) []byte{unpercent, unform, unescape, unwide} {
		if s.over() {
			return
		}
		if plain := decode(b); plain != nil {
			each(plain)
		}
	}
	if s.over() {
		return
	}
	unbase64(b, s.length*4/3, func(plain []byte, packed bool) bool { // three bytes make four characters
		s.packed = s.packed || packed
		each(plain)
		return s.over()
	})
}

// Body checks the body of a request once decompressed as its Content-Encoding says. One that is not text, or that holds an
// archive or a large binary file in base64, could hide a value: it is refused as Unreadable, unless allow says that this
// sandbox may send it (network.unreadable), and looked through all the same.
func (l *List) Body(encoding string, body []byte, limit int64, allow bool, to ...string) error {
	plain, err := Decompress(encoding, body, limit)
	return l.judge(body, plain, err, allow, to, nil)
}

// Part checks one of the parts that a body was unpacked into, as Body does. They share an effort.
func (l *List) Part(effort *Effort, part []byte, allow bool, to ...string) error {
	return l.judge(part, part, nil, allow, to, effort)
}

func (l *List) judge(body, plain []byte, err error, allow bool, to []string, effort *Effort) error {
	if err == nil && (!utf8.Valid(plain) || bytes.IndexByte(plain, 0) >= 0) {
		err = &Unreadable{"it is not text"}
	}
	packed, wrong := l.check("body", body, to, effort)
	if wrong == nil && !bytes.Equal(body, plain) {
		packed, wrong = l.check("body", plain, to, effort)
	}
	switch {
	case wrong != nil:
		return wrong
	case allow:
		return nil
	case err == nil && packed:
		return &Unreadable{"it holds an archive or a binary file, in base64"}
	}
	return err
}
