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
// as in PEM and YAML. It also says of each stretch, the first time, whether it holds a file that cannot be read.
func unbase64(b []byte, shortest int, each func(plain []byte, packed bool) bool) {
	run, lines, cut := make([]byte, 0, 256), make([]int, 0, 16), false // lines is where each one starts in the stretch
	for i := 0; i <= len(b); i++ {
		if i < len(b) {
			c, first := b[i], cut || len(run) == 0
			cut = c == '\r' || c == '\n' || cut && (c == ' ' || c == '\t')
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '+', c == '/':
			case c == '-':
				c = '+'
			case c == '_':
				c = '/'
			case cut:
				continue
			default:
				c = 0
			}
			if c != 0 {
				if first {
					lines = append(lines, len(run))
				}
				run = append(run, c)
				continue
			}
		}
		if len(run) >= shortest {
			for from := range 4 {
				if each(ungroup(run[from:]), from == 0 && packed(run, lines)) {
					return
				}
			}
		}
		run, lines = run[:0], lines[:0]
	}
}

// ungroup decodes base64 with no padding, up to its last whole byte.
func ungroup(run []byte) []byte {
	plain := make([]byte, base64.RawStdEncoding.DecodedLen(len(run)))
	n, _ := base64.RawStdEncoding.Decode(plain, run)
	return plain[:n]
}

// archives are how compressed files start.
var archives = []string{"\x1f\x8b\x08", "PK\x03\x04", "BZh9", "\xfd7zXZ\x00", "\x28\xb5\x2f\xfd", "7z\xbc\xaf\x27\x1c", "%PDF-"}

// packed says whether a stretch of base64 holds a file that is not text: an archive, or anything else from a size that keys,
// signatures and icons do not reach. The file can start at any line: what comes before it, such as the last word of a MIME
// header or of PEM's first line, reads like base64 too. A list of words or of hex numbers, one on each line, is not base64.
func packed(run []byte, lines []int) bool {
	const large, wrapped = 4 << 10, 60 // PEM cuts its lines at 64 characters, MIME at 76
	for _, at := range lines {
		start := ungroup(run[at:min(at+8, len(run))]) // as long as the longest of archives
		if slices.ContainsFunc(archives, func(archive string) bool { return bytes.HasPrefix(start, []byte(archive)) }) {
			return true
		}
	}
	end := func(line int) int { // of a line, in the stretch
		if line+1 < len(lines) {
			return lines[line+1]
		}
		return len(run)
	}
	for i := 0; i < len(lines); {
		width, last := end(i)-lines[i], i // a file's lines are as long as its first one, but the last
		for last+1 < len(lines) && end(last+1)-lines[last+1] == width {
			last++
		}
		whole := run[lines[i]:end(last)]
		size := len(whole)
		if last+1 < len(lines) {
			if rest := end(last+1) - lines[last+1]; rest < width {
				size += rest
			}
		}
		if i == 0 { // nothing comes before: all of it is judged, however its lines are cut
			whole, size = run, len(run)
		}
		if width >= wrapped && base64.RawStdEncoding.DecodedLen(size) >= large && !hexLike(whole) && !legible(ungroup(whole)) {
			return true
		}
		i = last + 1
	}
	return false
}

// hexLike says whether a stretch misses the letters after F, in one case at least.
func hexLike(run []byte) bool {
	return !bytes.ContainsAny(run, "GHIJKLMNOPQRSTUVWXYZ") || !bytes.ContainsAny(run, "ghijklmnopqrstuvwxyz")
}

// legible says whether b is UTF-8, its last character cut or not.
func legible(b []byte) bool {
	for cut := range min(utf8.UTFMax, len(b)+1) {
		if utf8.Valid(b[:len(b)-cut]) {
			return true
		}
	}
	return false
}
