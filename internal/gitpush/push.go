// Package gitpush reads what git sends in a push: the branches to change, then a pack with every new object. The proxy looks
// there for the branches and for the forbidden values (docs/plan.md, "The proxy"). What it cannot read is an error, never
// passed on.
package gitpush

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Command asks for a branch or a tag to be made, moved or deleted.
type Command struct {
	Old, New string // the commits, None for a branch that is not there
	Ref      string
}

// None stands for no commit, in a Command.
const None = "0000000000000000000000000000000000000000"

// Push is a push that was read.
type Push struct {
	Commands []Command
	Head     []byte // what comes before the pack, as it was sent
	pack     []byte
	can      []string // what the git that sends it can do
}

var (
	command = regexp.MustCompile(`^([0-9a-f]{40}) ([0-9a-f]{40}) (refs/[^\x00-\x20\x7f]+)$`)
	shallow = regexp.MustCompile(`^shallow [0-9a-f]{40}$`)
)

// Read reads the body of a push. One without a command is git's try before a large one.
func Read(body []byte) (*Push, error) {
	p := &Push{}
	rest := body
	for {
		line, after, flush, err := packet(rest)
		if err != nil {
			return nil, err
		}
		rest = after
		if flush {
			break
		}
		text, capabilities, first := strings.Cut(string(line), "\x00")
		if text = strings.TrimSuffix(text, "\n"); shallow.MatchString(text) && !first {
			continue
		}
		c := command.FindStringSubmatch(text)
		switch {
		case c == nil:
			return nil, errors.New("this push holds a line that is not a branch to change: a signed push is not supported")
		case first != (len(p.Commands) == 0): // git's servers read them on any line
			return nil, errors.New("this push says what its git can do elsewhere than on its first branch")
		}
		for one := range strings.FieldsSeq(capabilities) {
			for _, not := range []string{"push-options", "push-cert", "object-format="} {
				if strings.HasPrefix(one, not) && one != "object-format=sha1" { // its value is not quoted: it was not checked, and this is logged
					return nil, errors.New("this push asks for what is not supported here: " + strings.TrimSuffix(not, "="))
				}
			}
		}
		p.Commands = append(p.Commands, Command{c[1], c[2], c[3]})
		p.can = append(p.can, strings.Fields(capabilities)...)
	}
	p.Head, p.pack = body[:len(body)-len(rest)], rest
	adds := false
	for _, c := range p.Commands {
		adds = adds || c.New != None
	}
	if adds != (len(rest) > 0) {
		return nil, errors.New("this push does not hold a pack where it should, or holds one where it should not")
	}
	return p, nil
}

// Refusal is a git server's answer that refuses every branch of a push, and says why. It is nil where git asks for none.
func (p *Push) Refusal(why string) []byte {
	if !slices.Contains(p.can, "report-status") && !slices.Contains(p.can, "report-status-v2") {
		return nil
	}
	why = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, why)
	report := pkt("unpack ok\n")
	for _, c := range p.Commands[:min(len(p.Commands), 100)] { // git says of the others that nothing was reported
		report += pkt("ng " + c.Ref[:min(len(c.Ref), 1000)] + " " + why[:min(len(why), 1000)] + "\n")
	}
	report += "0000"
	if !slices.Contains(p.can, "side-band-64k") {
		return []byte(report)
	}
	var all strings.Builder
	for piece := range slices.Chunk([]byte(report), 60_000) {
		all.WriteString(pkt("\x01" + string(piece))) // the first band is the report
	}
	return []byte(all.String() + "0000")
}

func pkt(text string) string { return fmt.Sprintf("%04x%s", len(text)+4, text) }

// packet cuts the first of the lines that git's protocol is made of: four digits for its length, themselves included. A
// length of zero ends a group of lines.
func packet(b []byte) (line, rest []byte, flush bool, err error) {
	wrong := errors.New("this is not what git sends in a push")
	if len(b) < 4 {
		return nil, nil, false, wrong
	}
	n, err := strconv.ParseUint(string(b[:4]), 16, 16)
	switch {
	case err != nil, n > 0 && n < 5, int(n) > len(b):
		return nil, nil, false, wrong
	case n == 0:
		return nil, b[4:], true, nil
	}
	return b[4:n], b[n:], false, nil
}

// WithoutThin changes the first answer of a git server to a push, so that git sends whole objects or changes against others
// of the same pack: one against an object that the server holds could not be read here. It gives the new start of the
// answer from the old one, which holds the first two groups' first lines, and how many bytes of the old one it stands for.
func WithoutThin(start []byte) (changed []byte, read int, err error) {
	wrong := errors.New("the server's answer to a push is not git's")
	line, rest, flush, err := packet(start)
	if err != nil || flush || string(bytes.TrimSuffix(line, []byte("\n"))) != "# service=git-receive-pack" {
		return nil, 0, wrong
	}
	if _, rest, flush, err = packet(rest); err != nil || !flush {
		return nil, 0, wrong
	}
	before := len(start) - len(rest)
	line, rest, flush, err = packet(rest)
	name, capabilities, found := bytes.Cut(line, []byte{0})
	if err != nil || flush || !found {
		return nil, 0, wrong
	}
	kept := []string{"no-thin"}
	for one := range strings.FieldsSeq(string(capabilities)) {
		if one != "no-thin" && one != "push-options" && !strings.HasPrefix(one, "push-cert") {
			kept = append(kept, one)
		}
	}
	text := string(name) + "\x00" + strings.Join(kept, " ") + "\n"
	if len(text) > 65_000 {
		return nil, 0, wrong
	}
	changed = append(append(changed, start[:before]...), pkt(text)...)
	return changed, len(start) - len(rest), nil
}
