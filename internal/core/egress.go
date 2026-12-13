package core

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// An egress list names the hosts a sandbox may reach through the host's proxy:
//
//	example.com     that host exactly
//	*.example.com   any host below it, at any depth, but not example.com itself
//	*               any host
//
// Whatever the list says, only public addresses are ever reached: see PublicAddr.

// NormalizeEgress validates patterns and returns them lower-cased, sorted, without repeats,
// joined by commas. No patterns give the empty string: no network.
func NormalizeEgress(patterns []string) (string, error) {
	seen := map[string]bool{}
	var out []string
	for _, pattern := range patterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		host := strings.TrimPrefix(pattern, "*.")
		if pattern != "*" && !validHost(host) {
			return "", fmt.Errorf("%w: egress pattern %q", ErrInvalid, pattern)
		}
		if !seen[pattern] {
			seen[pattern] = true
			out = append(out, pattern)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ","), nil
}

// validHost accepts DNS names of letters, digits and hyphens with at least one dot.
func validHost(host string) bool {
	if len(host) == 0 || len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// AllowHost reports whether a normalized egress list permits a host name. An address written
// as a literal is a host like any other: it is permitted only by "*".
func AllowHost(egress, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if egress == "" || host == "" {
		return false
	}
	for _, pattern := range strings.Split(egress, ",") {
		switch {
		case pattern == "*":
			return true
		case strings.HasPrefix(pattern, "*."):
			if strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1 {
				return true
			}
		case pattern == host:
			return true
		}
	}
	return false
}

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		"::/127", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16",
		"fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(cidr))
	}
	return out
}()

// PublicAddr reports whether an address is on the public internet. Private, loopback,
// link-local (which includes cloud metadata), carrier-grade NAT, multicast, documentation and
// tunnelling ranges are not. A sandbox must never reach the host, its LAN or its neighbours.
func PublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, prefix := range blocked {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// A host service is something the operator of the host runs and gives a host name, such as
// an internal API the agents call: "api.internal" for something made up, or the real
// name of a site on the operator's own network. A sandbox granted the name reaches the address
// the operator configured for it, and nothing else at that address. Which address a name
// stands for is the operator's configuration, never the sandbox's or its creator's.

// NormalizeServices validates service host names and returns them sorted, without repeats,
// joined by commas.
func NormalizeServices(names []string) (string, error) {
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !validHost(name) {
			return "", fmt.Errorf("%w: service host name %q", ErrInvalid, name)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ","), nil
}

func listed(list, name string) bool {
	for _, item := range strings.Split(list, ",") {
		if item == name {
			return true
		}
	}
	return false
}

// GrantedService reports which of a sandbox's services a host name refers to, if any.
func GrantedService(services, host string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if name == "" || !listed(services, name) {
		return "", false
	}
	return name, true
}
