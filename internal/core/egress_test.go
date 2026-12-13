package core

import (
	"math/rand"
	"net/netip"
	"testing"
)

func TestNormalizeEgress(t *testing.T) {
	got, err := NormalizeEgress([]string{" PyPI.org", "*.pythonhosted.org", "pypi.org", ""})
	if err != nil || got != "*.pythonhosted.org,pypi.org" {
		t.Fatalf("%q %v", got, err)
	}
	if got, _ := NormalizeEgress(nil); got != "" {
		t.Fatalf("empty list: %q", got)
	}
	for _, bad := range []string{"localhost", "exa mple.com", "*.com.", "a..b", "-a.com", "*.*.com", "http://a.com", "a.com:443", "a.com/x", "1.2.3.4/8", "*x.com"} {
		if _, err := NormalizeEgress([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAllowHost(t *testing.T) {
	list := "*.example.com,pypi.org"
	for host, want := range map[string]bool{
		"pypi.org": true, "PyPI.org.": true, "a.example.com": true, "a.b.example.com": true,
		"example.com": false, "notexample.com": false, "evilexample.com": false, "pypi.org.evil.net": false,
		"xpypi.org": false, "": false, "1.1.1.1": false,
	} {
		if got := AllowHost(list, host); got != want {
			t.Errorf("AllowHost(%q) = %v", host, got)
		}
	}
	if AllowHost("", "pypi.org") {
		t.Error("no network allowed a host")
	}
	if !AllowHost("*", "anything.example") || !AllowHost("*", "1.1.1.1") {
		t.Error("* refused a host")
	}
}

func TestPublicAddr(t *testing.T) {
	for _, public := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "172.32.0.1", "100.128.0.1"} {
		if !PublicAddr(netip.MustParseAddr(public)) {
			t.Errorf("%s refused", public)
		}
	}
	for _, private := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.0.10", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:192.168.1.1", "64:ff9b::7f00:1", "2002:7f00:1::", "fe80::1%eth0",
	} {
		if PublicAddr(netip.MustParseAddr(private)) {
			t.Errorf("%s allowed", private)
		}
	}
	if PublicAddr(netip.Addr{}) {
		t.Error("the zero address allowed")
	}
	// Whatever is drawn from a blocked range stays blocked, mapped into IPv6 or not.
	rng := rand.New(rand.NewSource(2))
	for i := 0; i < 20000; i++ {
		prefix := blocked[rng.Intn(len(blocked))]
		raw := prefix.Addr().AsSlice()
		for bit := prefix.Bits(); bit < len(raw)*8; bit++ {
			if rng.Intn(2) == 1 {
				raw[bit/8] |= 1 << (7 - bit%8)
			}
		}
		addr, _ := netip.AddrFromSlice(raw)
		if PublicAddr(addr) || (addr.Is4() && PublicAddr(netip.AddrFrom16(addr.As16()))) {
			t.Fatalf("%s in %s allowed", addr, prefix)
		}
	}
}

func TestServices(t *testing.T) {
	if got, err := NormalizeServices([]string{"mail.internal", " api.internal", "api.internal", "ai.example.com"}); err != nil || got != "ai.example.com,api.internal,mail.internal" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"Board", "a..b", "a_b", "-x", "x-.y", "a b", "a,b", ".internal", "a:80", "*.example.com"} {
		if _, err := NormalizeServices([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for host, want := range map[string]string{
		"api.internal": "api.internal", "API.internal.": "api.internal", "ai.example.com": "ai.example.com",
		"other.internal": "", "api": "", "api.internal.evil.com": "", "x.api.internal": "", "example.com": "", "": "",
	} {
		if name, _ := GrantedService("ai.example.com,api.internal", host); name != want {
			t.Errorf("GrantedService(%q) = %q, want %q", host, name, want)
		}
	}
	if _, ok := GrantedService("", "api.internal"); ok {
		t.Error("a sandbox with no services was granted one")
	}
	lim := Limits{MemMiB: 256, Slots: 2, MaxVCPUs: 1, MaxMemMiB: 256, Services: "api.internal"}
	spec := Spec{Image: "base", VCPUs: 1, MemMiB: 128, Services: "api.internal"}
	if _, err := Create(State{}, lim, "a", spec, 0); err != nil {
		t.Fatalf("an offered service: %v", err)
	}
	spec.Services = "mail.internal"
	if _, err := Create(State{}, lim, "a", spec, 0); err == nil {
		t.Fatal("a service the host does not offer was accepted")
	}
}
