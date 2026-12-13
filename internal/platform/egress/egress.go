// Package egress is the only way out of a sandbox: an HTTP proxy the host runs for it. It
// accepts CONNECT (for TLS) and plain HTTP requests, asks a policy whether the named host is
// permitted, resolves the name itself, refuses any address the policy does not call public,
// and connects to the address it checked. The sandbox never resolves names and never chooses
// an address, so a name that resolves to something private gains nothing.
package egress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Proxy struct {
	// Allow reports whether the sandbox may reach a host name.
	Allow func(host string) bool
	// Public reports whether an address may be connected to.
	Public func(netip.Addr) bool
	// Service, when set, maps a host name to the address of a service the operator of this
	// host offers to this sandbox. Such an address is dialled as given: it is the operator's
	// choice and may well be private. HOST:PORT takes every request; HOST alone keeps the port
	// that was asked for, 80 or 443; unix:/PATH is a socket on this host.
	Service func(host string) (address string, ok bool)
	// Caller names the sandbox. A plain http request to a service carries it in the
	// Kekkai-Sandbox header, whatever the sandbox put there: the service can trust it as far
	// as it trusts whoever can connect to it. A service whose address names a port or a socket
	// is reached by plain http only, so every request it gets carries the header; one given as
	// a host alone also takes TLS tunnels on port 443, which carry nothing from the host.
	Caller string
	// Resolve looks a name up. Nil uses the system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Dial connects to a checked address. Nil uses TCP.
	Dial func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
}

// CallerHeader is the request header that tells a service which sandbox is calling.
const CallerHeader = "Kekkai-Sandbox"

const (
	requestTimeout = 15 * time.Second
	dialTimeout    = 10 * time.Second
	idleTimeout    = 5 * time.Minute
)

// Serve answers connections on l until it is closed.
func (p *Proxy) Serve(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func refuse(conn net.Conn, status int, reason string) {
	body := reason + "\n"
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}

func (p *Proxy) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(requestTimeout))
	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	tunnel := req.Method == http.MethodConnect
	target, fallback := req.Host, "443"
	if !tunnel {
		if req.URL.Scheme != "http" || req.URL.Host == "" {
			refuse(conn, 400, "kekkai: this is a proxy; send an absolute http:// URL or CONNECT")
			return
		}
		target, fallback = req.URL.Host, "80"
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, fallback
	}
	// Only the two web ports: a permitted host name is not a licence to reach its other services.
	// Port 80 in a tunnel is plain http from a client that tunnels everything, as Node does.
	if port != "443" && port != "80" || (!tunnel && port != "80") {
		refuse(conn, 403, "kekkai: only ports 443 (CONNECT) and 80 (http) leave the sandbox")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	var upstream net.Conn
	address, service := p.service(host)
	switch {
	case service:
		network := "tcp"
		_, _, split := net.SplitHostPort(address)
		if path, unix := strings.CutPrefix(address, "unix:"); unix {
			network, address = "unix", path
		} else if split != nil {
			address = net.JoinHostPort(address, port) // an address without a port keeps the one asked for
		}
		// One listener takes every request to such a service, and it trusts the caller header.
		// A raw tunnel would let the sandbox write that header itself.
		if port == "443" && (network == "unix" || split == nil) {
			refuse(conn, 403, "kekkai: the service "+host+" takes plain http only")
			return
		}
		if upstream, err = (&net.Dialer{}).DialContext(ctx, network, address); err != nil {
			err = fmt.Errorf("the service %s is not answering", host)
		}
	case !p.Allow(host):
		refuse(conn, 403, "kekkai: "+host+" is not on this sandbox's egress list")
		return
	default:
		upstream, err = p.connect(ctx, host, port)
	}
	if err != nil {
		refuse(conn, 502, "kekkai: "+err.Error())
		return
	}
	defer func() { _ = upstream.Close() }()
	if tunnel {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		if port == "443" {
			go func() { _, _ = io.Copy(idle{upstream}, reader); closeWrite(upstream) }()
			_, _ = io.Copy(idle{conn}, upstream)
			return
		}
		// Plain http inside the tunnel: it is read here like a request sent to the proxy itself.
		_ = conn.SetReadDeadline(time.Now().Add(requestTimeout))
		if req, err = http.ReadRequest(reader); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Time{})
	}
	// One request per connection: the next one could name another host.
	req.Close = true
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if service {
		for name := range req.Header { // and its look-alikes, which some servers fold into one name
			if strings.EqualFold(strings.ReplaceAll(name, "_", "-"), CallerHeader) {
				delete(req.Header, name)
			}
		}
		req.Header.Set(CallerHeader, p.Caller)
		req.Trailer = nil // a trailer could carry the name too
	}
	if err := req.Write(upstream); err != nil {
		return
	}
	_, _ = io.Copy(idle{conn}, upstream)
}

func (p *Proxy) service(host string) (string, bool) {
	if p.Service == nil {
		return "", false
	}
	return p.Service(host)
}

// connect resolves host and dials the first address the policy calls public.
func (p *Proxy) connect(ctx context.Context, host, port string) (net.Conn, error) {
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad port %q", port)
	}
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{literal}
	} else if p.Resolve != nil {
		addrs, err = p.Resolve(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("cannot resolve %s", host)
		}
	} else if addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
		return nil, fmt.Errorf("cannot resolve %s", host)
	}
	last := fmt.Errorf("%s has no public address", host)
	for _, addr := range addrs {
		if !p.Public(addr) {
			continue
		}
		target := netip.AddrPortFrom(addr.Unmap(), uint16(number))
		var conn net.Conn
		if p.Dial != nil {
			conn, err = p.Dial(ctx, target)
		} else {
			conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", target.String())
		}
		if err == nil {
			return conn, nil
		}
		last = fmt.Errorf("cannot connect to %s", host)
	}
	return nil, last
}

// idle is a writer that gives up on a peer that accepts nothing for idleTimeout.
type idle struct{ net.Conn }

func (c idle) Write(p []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(idleTimeout))
	return c.Conn.Write(p)
}

func closeWrite(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
}
