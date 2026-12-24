package values

import (
	"bytes"
	"encoding/base64"
	"strconv"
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
		if c, ok := hex(b, i+1, 2); b[i] == '%' && ok {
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

// unform decodes a form, where a space is a +. It only matters after a line break: a + is also a character of base64, and an
// indented line of it would read wrong.
func unform(b []byte) []byte {
	if bytes.IndexByte(b, '+') < 0 || !bytes.Contains(b, []byte("%0")) {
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
		if b[i] != '\\' || i+1 == len(b) {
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
	n, err := strconv.ParseUint(string(b[at:at+digits]), 16, 32)
	return rune(n), err == nil //nolint:gosec // four digits at most
}

// unwide drops zeros, which makes UTF-16 read like the rest.
func unwide(b []byte) []byte {
	if bytes.IndexByte(b, 0) < 0 {
		return nil
	}
	return bytes.ReplaceAll(b, []byte{0}, nil)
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
// as in PEM and YAML.
func unbase64(b []byte, shortest int, each func([]byte) bool) {
	run, cut := make([]byte, 0, 256), false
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
				if each(plain[:n]) {
					return
				}
			}
		}
		run = run[:0]
	}
}
