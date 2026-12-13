package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// The origin stands for a public web server. The test resolver gives it a "public" name and
// the test dialer sends every checked connection to it, recording the address that was checked.
func rig(t *testing.T) (proxyURL *url.URL, dialed *[]string) {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "origin saw %s %s host=%s proxy-auth=%q", r.Method, r.URL.Path, r.Host, r.Header.Get("Proxy-Authorization"))
	}))
	t.Cleanup(origin.Close)
	names := map[string][]string{
		"good.example":    {"93.184.216.34"},
		"rebind.example":  {"127.0.0.1", "10.0.0.5"},
		"mixed.example":   {"192.168.1.1", "93.184.216.35"},
		"denied.example":  {"93.184.216.36"},
		"missing.example": nil,
	}
	var seen []string
	proxy := &Proxy{
		Allow: func(host string) bool { return host != "denied.example" },
		Public: func(addr netip.Addr) bool {
			return !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast()
		},
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			list, ok := names[host]
			if !ok || list == nil {
				return nil, errors.New("no such host")
			}
			var out []netip.Addr
			for _, item := range list {
				out = append(out, netip.MustParseAddr(item))
			}
			return out, nil
		},
		Dial: func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			seen = append(seen, addr.String())
			return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
		},
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go proxy.Serve(l)
	proxyURL, _ = url.Parse("http://" + l.Addr().String())
	return proxyURL, &seen
}

func get(t *testing.T, proxy *url.URL, target string) (int, string) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestPlainHTTP(t *testing.T) {
	proxy, dialed := rig(t)
	status, body := get(t, proxy, "http://good.example/path")
	if status != 200 || body != `origin saw GET /path host=good.example proxy-auth=""` {
		t.Fatalf("%d %q", status, body)
	}
	if fmt.Sprint(*dialed) != "[93.184.216.34:80]" {
		t.Fatalf("dialed %v", *dialed)
	}
	for target, want := range map[string]int{
		"http://denied.example/":      403, // not on the list
		"http://rebind.example/":      502, // resolves only to private addresses
		"http://missing.example/":     502,
		"http://good.example:8080/":   403, // not a web port
		"http://127.0.0.1/":           502, // a literal private address
		"http://169.254.169.254/meta": 502,
		"http://[::1]/":               502,
	} {
		if status, body := get(t, proxy, target); status != want || !strings.HasPrefix(body, "kekkai: ") {
			t.Errorf("%s: %d %q, want %d", target, status, body, want)
		}
	}
	if len(*dialed) != 1 {
		t.Fatalf("a refused request reached the dialer: %v", *dialed)
	}
	// Of several addresses, only a public one is used.
	if status, _ := get(t, proxy, "http://mixed.example/"); status != 200 || (*dialed)[1] != "93.184.216.35:80" {
		t.Fatalf("mixed: %d %v", status, *dialed)
	}
}

func connect(t *testing.T, proxy *url.URL, target string) (string, net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	reader := bufio.NewReader(conn)
	line, _ := reader.ReadString('\n')
	return strings.TrimSpace(line), conn, reader
}

func TestConnect(t *testing.T) {
	proxy, dialed := rig(t)
	for target, want := range map[string]string{
		"denied.example:443":    "HTTP/1.1 403 Forbidden",
		"good.example:22":       "HTTP/1.1 403 Forbidden",
		"good.example:8080":     "HTTP/1.1 403 Forbidden",
		"denied.example:80":     "HTTP/1.1 403 Forbidden", // port 80 in a tunnel is plain http, for the same hosts
		"rebind.example:443":    "HTTP/1.1 502 Bad Gateway",
		"192.168.0.10:443":      "HTTP/1.1 502 Bad Gateway",
		"[::ffff:10.0.0.1]:443": "HTTP/1.1 502 Bad Gateway",
	} {
		if got, _, _ := connect(t, proxy, target); got != want {
			t.Errorf("CONNECT %s: %q, want %q", target, got, want)
		}
	}
	if len(*dialed) != 0 {
		t.Fatalf("a refused tunnel reached the dialer: %v", *dialed)
	}
	// A permitted tunnel carries bytes both ways untouched.
	status, conn, reader := connect(t, proxy, "good.example:443")
	if status != "HTTP/1.1 200 Connection established" || fmt.Sprint(*dialed) != "[93.184.216.34:443]" {
		t.Fatalf("%q %v", status, *dialed)
	}
	_, _ = reader.ReadString('\n') // the blank line ending the proxy's answer
	_, _ = io.WriteString(conn, "GET /through HTTP/1.1\r\nHost: good.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "origin saw GET /through host=good.example") {
		t.Fatalf("through the tunnel: %q", body)
	}
}

func TestNotAProxyRequest(t *testing.T) {
	proxy, _ := rig(t)
	conn, _ := net.Dial("tcp", proxy.Host)
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: good.example\r\n\r\n")
	if line, _ := bufio.NewReader(conn).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 400") {
		t.Fatalf("origin-form request: %q", line)
	}
}

func TestService(t *testing.T) {
	lookAlike := strings.ReplaceAll(CallerHeader, "-", "_") // some servers fold it into the same name
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "api saw %s host=%s", r.URL.Path, r.Host)
	}))
	defer api.Close()
	// A service on a socket, which says who it was told is calling.
	socket := filepath.Join(t.TempDir(), "gate.sock")
	gate, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Close() }()
	go func() {
		_ = http.Serve(gate, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "caller=%s", strings.Join(append(r.Header.Values(CallerHeader), r.Header[lookAlike]...), "+"))
		}))
	}()
	proxy := &Proxy{
		Caller: "sandbox-7",
		Allow:  func(string) bool { return false }, // no egress list at all
		Public: func(netip.Addr) bool { return false },
		Service: func(host string) (string, bool) {
			if host == "api.internal" {
				return api.Listener.Addr().String(), true // a loopback address: the operator's choice
			}
			if host == "site.internal" {
				return "127.0.0.1", true // no port: the one asked for is kept, and nothing listens on 80
			}
			if host == "down.internal" {
				return "127.0.0.1:1", true
			}
			if host == "gate.internal" {
				return "unix:" + socket, true
			}
			return "", false
		},
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = l.Close() }()
	go proxy.Serve(l)
	via, _ := url.Parse("http://" + l.Addr().String())
	if status, body := get(t, via, "http://api.internal/jobs"); status != 200 || body != "api saw /jobs host=api.internal" {
		t.Fatalf("granted service: %d %q", status, body)
	}
	// The service hears the caller from the host, whatever the sandbox claimed.
	request, _ := http.NewRequest("GET", "http://gate.internal/", nil)
	request.Header.Set(CallerHeader, "someone-else")
	request.Header[lookAlike] = []string{"someone-else"}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(via)}}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	said, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if string(said) != "caller=sandbox-7" {
		t.Fatalf("a service on a socket heard %q", said)
	}
	// The same from a client that tunnels plain http, as Node's fetch does.
	tunnel, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunnel.Close() }()
	_, _ = io.WriteString(tunnel, "CONNECT gate.internal:80 HTTP/1.1\r\nHost: gate.internal:80\r\n\r\n")
	inside := bufio.NewReader(tunnel)
	if line, _ := inside.ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("tunnel to a service on port 80: %q", line)
	}
	_, _ = inside.ReadString('\n')
	_, _ = io.WriteString(tunnel, "GET / HTTP/1.1\r\nHost: gate.internal\r\nKekkai-Sandbox: someone-else\r\n\r\n")
	tunnelled, err := http.ReadResponse(inside, nil)
	if err != nil {
		t.Fatal(err)
	}
	said, _ = io.ReadAll(tunnelled.Body)
	if string(said) != "caller=sandbox-7" {
		t.Fatalf("through a tunnel the service heard %q", said)
	}
	// No raw tunnel to a service that trusts the header: inside one the sandbox writes it.
	for _, target := range []string{"gate.internal:443", "api.internal:443"} {
		if status, _, _ := connect(t, via, target); status != "HTTP/1.1 403 Forbidden" {
			t.Errorf("CONNECT %s: %q", target, status)
		}
	}
	for target, want := range map[string]int{
		"http://other.internal/":                       403, // not granted
		"http://site.internal/":                        502, // granted; dialled on port 80 of its address
		"http://down.internal/":                        502, // granted, not answering
		"http://api.internal:8080/":                    403, // a name is not a licence for other ports
		"http://" + api.Listener.Addr().String() + "/": 403, // the address itself opens nothing
	} {
		if status, _ := get(t, via, target); status != want {
			t.Errorf("%s: %d, want %d", target, status, want)
		}
	}
}
