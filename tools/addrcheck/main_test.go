package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// addr writes an address without this file holding it, since the check reads this file too.
func addr(parts ...any) string { return fmt.Sprint(parts...) }

func ip(a, b, c, d int) string { return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d) }

func TestRefused(t *testing.T) {
	allowed := readAllowed(allowedList)
	private, public, v6 := ip(192, 168, 7, 9), ip(9, 9, 9, 9), addr("2a01", ":e0a", ":1::", 5)
	for _, line := range []string{
		private, public, v6,
		"host: " + private + ".", "http://" + private + ":8080/x", "[" + v6 + "]:443", private + "/24",
		ip(10, 0, 0, 0) + "/9", "see " + ip(10, 0, 0, 0), "x=" + private + ",y", "\"" + v6 + "\"", addr("fe80", "::1"),
		"from " + private + ": refused", addr("::ffff", ":", private),
		"inet addr:" + private, "host:" + private, "tcp:" + private + ":80", "IPv4:" + private, "ip4:" + public,
		"ip6:" + v6, "host:" + v6, "- " + private + ":8080:80", `"\n` + private + `"`, private + ".nip.io", private + "-eth0",
		ip(9, 7, 168, 192) + ".in-addr.arpa", addr("ip-192", "-168-7-9.internal"), private + ".." + private,
		private + "-" + public, "/" + private + "/",
		"http%3A%2F%2F" + private + "%2Fx", "http%3a%2f%2f" + private, "%5B" + v6 + "%5D", `"a\u003d` + private + `\u0022"`,
		`\u0022` + v6 + `\u0022`, `\x3d` + private, "\x1b[32m" + private + "\x1b[0m", "\x1b[01;31m\x1b[K" + v6 + "\x1b[m",
		`\u001b[32m` + private, `\033[1;32m` + private, "%" + ip(10, 1, 2, 3),
		private + "-pre-prod", private + "-president", private + "-rc1-eth0", strings.ReplaceAll(private, ".", `\.`),
		strings.ReplaceAll(private, ".", `\\.`), `\b` + strings.ReplaceAll(private, ".", `\.`) + `\b`, "ec2-" + strings.ReplaceAll(public, ".", "-") + ".compute",
	} {
		if !refused(line, allowed) {
			t.Errorf("let through: %s", line)
		}
	}
	for _, line := range []string{
		"127.0.0.1:8081", "[::1]:80", "192.0.2.10", "2001:db8::1/64", "0.0.0.0", "10.0.0.0/8 is private", "`::`",
		"[::ffff:127.0.0.1]", "v1.2.3", "1.2.3.4.5", "go1.27.5", "12:34:56", "12:34:56.789", "std::dead", "a: b", "::", "dead:beef",
		"@3d3c42e5aac5ba805825da76410c181273ba90b1", "v" + public, "",
		"::add-mask::x", "::add-path::", "Chrome/131.0.0.0", "1.2.3.4-rc1", "a::b", "std::cout", "aa:bb:cc:dd:ee:ff",
		"host:127.0.0.1:80", "1.2.0.192.in-addr.arpa", "ip-192-0-2-1.internal", "::ffff:192.0.2.1",
		"http%3A%2F%2F192.0.2.10%2Fx", "%5B2001:db8::1%5D", `\u003d127.0.0.1`, "\x1b[32m127.0.0.1\x1b[0m",
		"%20v" + public, `\u0022v` + public, "\x1b[32mv" + public, "\x1b[32m1.2.3.4-rc1", "1.2.3.4-beta.2", "1.2.3.4-pre", "1.2.3.4-preview.1", "1.2.3.4-preview3", "1.2.3.4-prerelease",
		`192\.0\.2\.1`, `v` + strings.ReplaceAll(public, ".", `\.`), "ec2-192-0-2-1.compute",
	} {
		if refused(line, allowed) {
			t.Errorf("refused: %s", line)
		}
	}
}

func TestCheck(t *testing.T) {
	bad := ip(192, 168, 7, 9)
	if got := check([]byte("a\n"+bad+"\n127.0.0.1\r\n"+bad+"\r\n"), nil); !slices.Equal(got, []int{2, 4}) {
		t.Errorf("lines %v, want 2 and 4", got)
	}
	utf := []byte{0xff, 0xfe}
	for _, c := range []byte("a\n" + bad + "\n") {
		utf = append(utf, c, 0)
	}
	if got := check(utf, nil); !slices.Equal(got, []int{2}) {
		t.Errorf("UTF-16: lines %v, want 2", got)
	}
	if got := check([]byte("\x00"+bad), nil); got != nil {
		t.Errorf("a binary file: %v", got)
	}
}
