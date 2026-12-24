package values

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
	"unicode/utf16"
	"unicode/utf8"
)

// Each decoder gives what a part of a request holds once decoded, or nil when there is nothing to decode. They read more
// than their format allows, and leave what they cannot read as it is: a server can be as tolerant.

// unpercent decodes %41, as in a URL or a form.
func unpercent(b []byte) []byte {
	if bytes.IndexByte(b, '%') < 0 {
		return nil
	}
	out, changed := make([]byte, 0, len(b)), false
	for i := 0; i < len(b); i++ {
		if b[i] != '%' { // on to the next one, all at once
			plain, _, _ := bytes.Cut(b[i:], []byte{'%'})
			out = append(out, plain...)
			i += len(plain) - 1
			continue
		}
		if c, ok := hex(b, i+1, 2); ok {
			out, changed = append(out, byte(c)), true //nolint:gosec // two digits make one byte
			i += 2
			continue
		}
		out = append(out, b[i])
	}
	if !changed {
		return nil
	}
	return out
}

// indented is a line break and a space, in a form: encoded once, or in a JSON text too.
var indented = regexp.MustCompile(`(?i)%(0[ad9]|5c[nrt])\+`)

// unform decodes a form, where a space is a +. It only matters for an indented line: a + is also a character of base64.
func unform(b []byte) []byte {
	if bytes.IndexByte(b, '+') < 0 || !indented.Match(b) {
		return nil
	}
	return unpercent(bytes.ReplaceAll(b, []byte("+"), []byte(" ")))
}

// unescape decodes the escapes of JSON: \u0041, \/ and \n.
func unescape(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return nil
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' { // on to the next one, all at once
			plain, _, _ := bytes.Cut(b[i:], []byte{'\\'})
			out = append(out, plain...)
			i += len(plain) - 1
			continue
		}
		if i+1 == len(b) {
			out = append(out, b[i])
			continue
		}
		i++
		switch b[i] {
		case 'n', 'r':
			out = append(out, '\n')
		case 't', 'b', 'f':
			out = append(out, ' ')
		case 'u':
			c, ok := hex(b, i+1, 4)
			if !ok {
				out = append(out, '\\', 'u')
				continue
			}
			i += 4
			// An emoji is two codes. A lone half takes nothing of what follows it: it could be hiding it.
			if low, ok := hex(b, i+3, 4); ok && b[i+1] == '\\' && b[i+2] == 'u' {
				if pair := utf16.DecodeRune(c, low); pair != utf8.RuneError {
					c = pair
					i += 6
				}
			}
			out = append(out, string(c)...)
		default:
			out = append(out, b[i])
		}
	}
	return out
}

func hex(b []byte, at, digits int) (rune, bool) {
	if at+digits > len(b) {
		return 0, false
	}
	var n rune
	for _, c := range b[at : at+digits] {
		switch low := c | 0x20; {
		case '0' <= c && c <= '9':
			n = n<<4 | rune(c-'0')
		case 'a' <= low && low <= 'f':
			n = n<<4 | rune(low-'a'+10)
		default:
			return 0, false
		}
	}
	return n, true
}

// unwide drops zeros, which makes UTF-16 read like the rest.
func unwide(b []byte) []byte {
	if bytes.IndexByte(b, 0) < 0 {
		return nil
	}
	return bytes.ReplaceAll(b, []byte{0}, nil)
}

// readable gives the stretches of b that can be read: whole if it is a text, or else around each run of so many characters
// of ASCII, in one byte or in UTF-16. In noise, one place in a thousand starts a run of 8.
func readable(b []byte, run int) [][]byte {
	if utf8.Valid(b) {
		return [][]byte{b}
	}
	const around = 8
	var out [][]byte
	from, to, start := 0, 0, 0 // the stretch being made, and the run being read
	for i := 0; i <= len(b); i++ {
		if i < len(b) && (b[i] >= ' ' && b[i] < 0x7f || b[i] == 0 || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
			continue
		}
		if i-start >= run {
			if first := max(0, start-around); to == 0 || first > to {
				if to > 0 {
					out = append(out, b[from:to])
				}
				from = first
			}
			to = min(len(b), i+around)
		}
		start = i + 1
	}
	if to > 0 {
		out = append(out, b[from:to])
	}
	return out
}

// latin reads as Latin-1 what is not UTF-8, for the values with an accent.
func latin(b []byte) []byte {
	if utf8.Valid(b) {
		return nil
	}
	out := make([]byte, 0, len(b)+len(b)/8)
	for _, c := range b {
		out = utf8.AppendRune(out, rune(c))
	}
	return out
}

// unbase64 decodes every stretch of b that can be base64 and is long enough, from each of the four places where a group can
// start: what comes just before, such as a path, reads like base64 too. A line can be cut anywhere and the next one indented,
// as in PEM and YAML. It also says of each whether it is a file that cannot be read, from the stretch's own start.
func unbase64(b []byte, shortest int, each func(plain []byte, packed bool) bool) {
	run, cut, line := make([]byte, 0, 256), false, 0 // line is the length of the stretch's first one
	for i := 0; i <= len(b); i++ {
		if i < len(b) {
			c := b[i]
			cut = c == '\r' || c == '\n' || cut && (c == ' ' || c == '\t')
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '+', c == '/':
				run = append(run, c)
				continue
			case c == '-':
				run = append(run, '+')
				continue
			case c == '_':
				run = append(run, '/')
				continue
			case cut:
				if line == 0 {
					line = len(run)
				}
				continue
			}
		}
		if len(run) >= shortest {
			for from := range 4 {
				group := run[from:]
				if len(group)%4 == 1 {
					group = group[:len(group)-1]
				}
				plain := make([]byte, base64.RawStdEncoding.DecodedLen(len(group)))
				n, _ := base64.RawStdEncoding.Decode(plain, group)
				if each(plain[:n], from == 0 && packed(run, line, plain[:n])) {
					return
				}
			}
		}
		run, line = run[:0], 0
	}
}

// archives are how compressed files start.
var archives = []string{"\x1f\x8b\x08", "PK\x03\x04", "BZh9", "\xfd7zXZ\x00", "\x28\xb5\x2f\xfd", "7z\xbc\xaf\x27\x1c", "%PDF-"}

// packed says whether a stretch of base64 is a file that is not text: an archive, or anything else from a size that keys,
// signatures and icons do not reach. A list of words or of hex numbers, one on each line, is not base64.
func packed(run []byte, line int, plain []byte) bool {
	const large, wrapped = 4 << 10, 60 // PEM cuts its lines at 64 characters, MIME at 76
	if slices.ContainsFunc(archives, func(start string) bool { return bytes.HasPrefix(plain, []byte(start)) }) {
		return true
	}
	return len(plain) >= large && (line == 0 || line >= wrapped) && !utf8.Valid(plain) &&
		bytes.ContainsAny(run, "GHIJKLMNOPQRSTUVWXYZ") && bytes.ContainsAny(run, "ghijklmnopqrstuvwxyz")
}
