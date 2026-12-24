package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// special are the IPv4 ranges that lead to my machine, to my network or to no server (IANA's special-purpose registry).
var special = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)

// In IPv6, only this range is the internet's, less the ones after it: tunnels (Teredo and 6to4 carry an IPv4 address of
// their own), tests and documentation.
var (
	internet6 = netip.MustParsePrefix("2000::/3")
	special6  = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, p := range list {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// Side is what the internet knows as my side: a sandbox that reached it would go around my router.
type Side struct{ own []netip.Prefix }

// NewSide makes it from my public IPv4 address and from the addresses of my machine's network cards. An internet provider
// gives a home up to a /48 of IPv6, my router and my other devices included, so all of it is refused.
func NewSide(addrs ...netip.Addr) Side {
	var s Side
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		bits := a.BitLen()
		if a.Is6() {
			bits = 48
		}
		if p, err := a.Prefix(bits); err == nil {
			s.own = append(s.own, p)
		}
	}
	return s
}

// Refused says why a sandbox cannot connect to an address, or nothing when it is one of the internet's. What is not known
// as the internet's is refused.
func (s Side) Refused(a netip.Addr) error {
	if a.Zone() != "" {
		return errors.New("an address with a zone is on a local network")
	}
	a = a.Unmap()
	if nat64.Contains(a) { // an IPv4 address written for a network that only has IPv6
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	holds := func(p netip.Prefix) bool { return p.Contains(a) }
	switch {
	case !a.IsValid(),
		a.Is4() && slices.ContainsFunc(special, holds),
		a.Is6() && (!internet6.Contains(a) || slices.ContainsFunc(special6, holds)):
		return errors.New("this address is not one of the internet's: a sandbox reaches neither my machine nor a local network")
	case slices.ContainsFunc(s.own, holds):
		return errors.New("this address is one of my side's")
	}
	return nil
}

// refusal is an error whose text the sandbox may read: it tells nothing of my side.
type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

// Resolver finds the addresses of a name: *net.Resolver.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// label is one part of a host name. Some real names hold an underscore.
var label = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// Resolve gives the addresses that a request for a host may connect to, all of them checked. The caller connects to one of
// these and never looks the name up again: a second answer could differ from the one checked here. When one address of a
// name is refused, the name is.
func (s Side) Resolve(ctx context.Context, r Resolver, host string) ([]netip.Addr, error) {
	if a, err := parseAddr(host); err == nil {
		if err := s.Refused(a); err != nil {
			return nil, refusal{fmt.Errorf("%s: %w", a, err)}
		}
		return []netip.Addr{a.Unmap()}, nil
	}
	name, err := hostName(host)
	if err != nil {
		return nil, refusal{err}
	}
	addrs, err := r.LookupNetIP(ctx, "ip", name+".") // with the last dot, no search domain of my machine is added
	if err != nil {
		return nil, fmt.Errorf("%s: its address was not found: %w", name, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s: it has no address", name)
	}
	for i, a := range addrs {
		if err := s.Refused(a); err != nil {
			return nil, refusal{fmt.Errorf("%s: %w", name, err)}
		}
		addrs[i] = a.Unmap()
	}
	return addrs, nil
}

// parseAddr reads a host that is an address, in the brackets of a URL or not.
func parseAddr(host string) (netip.Addr, error) {
	return netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
}

// hostName gives the one spelling of a host name, or refuses what is not one.
func hostName(host string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	switch {
	case len(name) > 253 || slices.ContainsFunc(labels, func(l string) bool { return !label.MatchString(l) }):
		return "", errors.New("the host is not a name that can be looked up")
	case last[0] >= '0' && last[0] <= '9':
		// 2130706433, 0x7f.1 and 0177.0.0.1 are 127.0.0.1 for some systems.
		return "", errors.New("the host is an address written in an unusual way")
	case len(labels) == 1 || last == "local" || last == "localhost":
		return "", errors.New("the host is a name of a local network")
	}
	return name, nil
}
