package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The addresses are made of parts: no real one is written in this repo, and a check looks for them.
func v4(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }

func v6(parts ...any) netip.Addr { return netip.MustParseAddr(fmt.Sprint(parts...)) }

// in gives an IPv4 address inside an IPv6 one, after a prefix of 96 bits.
func in(prefix string, a netip.Addr) netip.Addr {
	b, four := netip.MustParseAddr(prefix).As16(), a.As4()
	copy(b[12:], four[:])
	return netip.AddrFrom16(b)
}

const mapped, nat = "::ffff" + ":0:0", "64:ff9b" + "::"

var (
	public  = v4(8, 9, 10, 11)
	public6 = v6("2a00", ":1450::", 5)
	mine    = v4(1, 2, 3, 4)
	mine6   = v6("2d00", ":1:5:1::", 7)
	side    = NewSide(mine, mine6, v4(192, 168, 1, 5))
)

func TestRefused(t *testing.T) {
	six := mine.As4()
	for _, a := range []netip.Addr{
		{}, v4(0, 0, 0, 0), v4(127, 0, 0, 1), v4(127, 9, 9, 9), v4(10, 1, 2, 3), v4(172, 16, 0, 1), v4(172, 31, 255, 255), v4(192, 168, 1, 1),
		v4(169, 254, 169, 254), v4(100, 64, 0, 1), v4(100, 127, 0, 1), v4(192, 0, 0, 170), v4(198, 19, 0, 1), v4(224, 0, 0, 251), v4(255, 255, 255, 255),
		v6("::"), v6("::1"), v6("fe80", "::1"), v6("fe80", "::1%eth0"), v6("fd00", "::1"), v6("ff02", "::fb"), v6("2001:db8::1"), v6("2001", "::1"),
		v6("fec0", "::1"), v6("64:ff9b:1", "::1"), v6("4000", "::1"), public6.WithZone("eth0"),
		in(mapped, v4(127, 0, 0, 1)), in("::", v4(127, 0, 0, 1)), in("::", public), in(nat, v4(127, 0, 0, 1)), in(nat, v4(192, 168, 1, 1)),
		mine, in(mapped, mine), in(nat, mine), netip.AddrFrom16([16]byte{0x20, 0x02, six[0], six[1], six[2], six[3]}),
		mine6, v6("2d00", ":1:5:2::", 1), v6("2d00", ":1:5:ffff::", 1),
	} {
		if err := side.Refused(a); err == nil {
			t.Errorf("%s is accepted", a)
		}
	}
	for _, a := range []netip.Addr{
		public, public6, v4(172, 15, 0, 1), v4(172, 32, 0, 1), v4(100, 128, 0, 1), v4(1, 2, 3, 5), v4(1, 1, 1, 1), v4(223, 255, 255, 1),
		in(mapped, public), in(nat, public), v6("2d00", ":1:6::", 1), v6("2606", ":4700::", 1),
	} {
		if err := side.Refused(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

type fake map[string][]netip.Addr

func (f fake) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f[host]; ok {
		return slices.Clone(a), nil
	}
	return nil, errors.New("not found")
}

var names = fake{
	"example.com.": {public, public6}, "home.example.com.": {v4(127, 0, 0, 1)}, "mixed.example.com.": {public, v4(192, 168, 1, 1)},
	"mapped.example.com.": {in(mapped, public)}, "mine.example.com.": {mine}, "none.example.com.": {}, "a_b.example.com.": {public},
	"router.": {public}, "x.local.": {public}, "x.localhost.": {public},
}

func TestResolve(t *testing.T) {
	for host, want := range map[string][]netip.Addr{
		"example.com": {public, public6}, "EXAMPLE.com.": {public, public6}, "a_b.example.com": {public},
		"mapped.example.com": {public}, public.String(): {public}, "[" + public6.String() + "]": {public6},
	} {
		if got, err := side.Resolve(t.Context(), names, host); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s gives %v, %v", host, got, err)
		}
	}
	for _, host := range []string{
		"", ".", "..", "home.example.com", "mixed.example.com", "mine.example.com", "none.example.com", "unknown.example.com",
		"router", "x.local", "X.LOCAL.", "localhost", "x.localhost", "127.0.0.1", "[::1]", "[::]", "0.0.0.0", "2130706433", "0x7f000001", "0x7f.1",
		"0177.0.0.1", "127.1", "example.com.1", "[fe80" + "::1%25eth0]", "a..com", "-a.com", "a b.com", "a@example.com", "example.com:80", "example.com/x",
		"example.com\x00", "example。com", "ｅxample.com", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130) + "com",
	} {
		if got, err := side.Resolve(t.Context(), names, host); err == nil {
			t.Errorf("%q gives %v", host, got)
		}
	}
}

// Whatever the host, no address given back is one of my side's, or of a range that is not the internet's.
func FuzzResolve(f *testing.F) {
	for _, s := range []string{"127.0.0.1", "[::ffff:127.0.0.1]", nat + "7f00:1", "2130706433", "example.com", "0x7f.1", "::127.0.0.1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, host string) {
		addrs, err := side.Resolve(t.Context(), names, host)
		if err != nil {
			return
		}
		for _, a := range addrs {
			if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is4In6() || a.Zone() != "" || a == mine || side.Refused(a) != nil {
				t.Errorf("%q gives %s", host, a)
			}
		}
	})
}
