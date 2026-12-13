package httpapi

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// forwarder is a sandbox with one program in it.
type forwarder struct {
	Sandbox
	address string
}

func (f forwarder) Forward(ctx context.Context, _ int) (io.ReadWriteCloser, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", f.address)
}

// The path after the port is the program's own: it arrives as it was sent, where a mux would
// have decoded it or redirected it.
func TestPortForwardKeepsThePathAsSent(t *testing.T) {
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.RequestURI) }))
	defer inside.Close()
	outside := httptest.NewServer(New(forwarder{address: inside.Listener.Addr().String()}))
	defer outside.Close()
	for _, path := range []string{"/a%2Fb/c?d=%2F", "/a//b", "/a/../b", "/a/./b/", "/"} {
		// A raw request: a client library would tidy the path before sending it.
		c, err := net.Dial("tcp", outside.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "GET /ports/9000%s HTTP/1.1\r\nHost: program\r\nConnection: close\r\n\r\n", path)
		answer, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(answer.Body)
		_ = c.Close()
		if answer.StatusCode != 200 || string(got) != path {
			t.Errorf("sent %q, the program got %d %q", path, answer.StatusCode, got)
		}
	}
	answer, err := http.Get(outside.URL + "/ports/x/")
	if err != nil || answer.StatusCode != 400 {
		t.Fatalf("a port that is no number: %v %v", answer, err)
	}
}
