// Command addrcheck refuses the IP addresses that must not be published: every one but those kept for documentation, the
// loopback, and the few that a rule or a test is about, listed in allowed.txt (docs/publishing-checklist.md).
//
// It catches mistakes, not someone hiding an address: one split over two lines, or written as a single number, passes.
package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

//go:embed allowed.txt
var allowedList string

// documentation holds the ranges anyone may publish, and what every machine calls itself.
var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("::/127"), // :: and ::1
}

var (
	escapes    = regexp.MustCompile(`\\[nrt]`)
	encoded    = regexp.MustCompile(`%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\[[0-9;]*[mK]`) // the last: a terminal's colors
	v4         = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	v6         = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)
	dashed     = regexp.MustCompile(`(?i)\b(?:ip|ec2)-([0-9]{1,3}(?:-[0-9]{1,3}){3})\b`) // the host names some clouds give
	prerelease = regexp.MustCompile(`(?i)^-(alpha|beta|pre|preview|prerelease|rc)[.-]?[0-9]*([^A-Za-z0-9-]|$)`)
	mask       = regexp.MustCompile(`^/[0-9]{1,3}`)
)

// expression reads a regular expression as the text it looks for.
var expression = strings.NewReplacer(`\\.`, ".", `\.`, ".", `\b`, " ")

func main() {
	allowed := readAllowed(allowedList)
	status := 0
	for _, path := range os.Args[1:] {
		b, err := os.ReadFile(path) //nolint:gosec // the files to check are the arguments
		if err != nil {
			fmt.Fprintln(os.Stderr, "addrcheck:", err)
			status = 1
			continue
		}
		for _, line := range check(b, allowed) {
			// Only where it is: the log of a pull request's checks is public too.
			fmt.Fprintf(os.Stderr, "%s:%d: an IP address that is not one kept for documentation (docs/publishing-checklist.md)\n", path, line)
			status = 1
		}
	}
	os.Exit(status)
}

func readAllowed(list string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.Lines(list) {
		entry, _, _ := strings.Cut(line, "#")
		if entry = strings.TrimSpace(entry); entry != "" {
			out[strings.ToLower(entry)] = true
		}
	}
	return out
}

// check gives the lines of b that hold a refused address.
func check(b []byte, allowed map[string]bool) []int {
	s, ok := text(b)
	if !ok {
		return nil
	}
	var lines []int
	n := 0
	for line := range strings.Lines(s) {
		n++
		if refused(line, allowed) {
			lines = append(lines, n)
		}
	}
	return lines
}

// text decodes a file, UTF-16 included, which Windows PowerShell writes. It says no for a binary one.
func text(b []byte) (string, bool) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return string(b), bytes.IndexByte(b, 0) < 0
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 2; i+1 < len(b); i += 2 {
		units = append(units, order.Uint16(b[i:]))
	}
	return string(utf16.Decode(units)), true
}

func refused(line string, allowed map[string]bool) bool {
	line = escapes.ReplaceAllString(line, "  ")
	// An encoded character ends with a letter or a digit, which would make the address after it part of a name. The line is
	// read as it is too: a "%" can also come just before an address, whose first two digits are then no code.
	decoded := encoded.ReplaceAllString(line, " ")
	return holdsRefused(line, allowed) || holdsRefused(decoded, allowed) || holdsRefused(expression.Replace(decoded), allowed)
}

func holdsRefused(line string, allowed map[string]bool) bool {
	for _, m := range v4.FindAllStringIndex(line, -1) {
		word, before, after := line[m[0]:m[1]], line[:m[0]], line[m[1]:]
		if partOfVersion(word, before, after) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(after), ".in-addr.arpa") {
			parts := strings.Split(word, ".")
			slices.Reverse(parts)
			word = strings.Join(parts, ".")
		}
		if refusedWord(word, mask.FindString(after), allowed) {
			return true
		}
	}
	for _, m := range v6.FindAllStringIndex(line, -1) {
		word, before, after := line[m[0]:m[1]], line[:m[0]], line[m[1]:]
		if endsWithWord(before) {
			// "ip6:2d00:..." or "host:2d00:...": what is before the first colon belongs to the name.
			_, word, _ = strings.Cut(word, ":")
		}
		if startsWithWord(after) || !strings.ContainsAny(word, "0123456789") {
			continue // a name, such as std::cout
		}
		word = strings.TrimRight(word, ".")
		if !strings.HasSuffix(word, "::") {
			word = strings.TrimSuffix(word, ":")
		}
		if strings.Count(word, ":") >= 2 && refusedWord(word, mask.FindString(after), allowed) {
			return true
		}
	}
	for _, m := range dashed.FindAllStringSubmatch(line, -1) {
		if refusedWord(strings.ReplaceAll(m[1], "-", "."), "", allowed) {
			return true
		}
	}
	return false
}

// partOfVersion says whether four numbers are part of a longer name or number: v1.2.3.4, 1.2.3.4.5, 1.2.3.4-rc1,
// Chrome/131.0.0.0.
func partOfVersion(word, before, after string) bool {
	if endsWithWord(before) || startsWithWord(after) {
		return true
	}
	if n := len(before); n > 1 && before[n-1] == '.' && isDigit(before[n-2]) {
		return true
	}
	if len(after) > 1 && (after[0] == '.' && isDigit(after[1]) || prerelease.MatchString(after)) {
		return true
	}
	n := len(before)
	return strings.HasSuffix(word, ".0.0.0") && n > 1 && before[n-1] == '/' && isLetter(before[n-2])
}

func refusedWord(word, mask string, allowed map[string]bool) bool {
	a, err := netip.ParseAddr(word)
	if err != nil {
		return false
	}
	word = strings.ToLower(word)
	if allowed[word] || (mask != "" && allowed[word+mask]) {
		return false
	}
	return !slices.ContainsFunc(documentation, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

func endsWithWord(s string) bool   { return s != "" && isWord(s[len(s)-1]) }
func startsWithWord(s string) bool { return s != "" && isWord(s[0]) }

func isWord(c byte) bool   { return isDigit(c) || isLetter(c) || c == '_' }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
