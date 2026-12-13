// Package httpapi is how programs outside talk to Kekkai. It has two halves: the JSON shapes
// the kekkai command reads and prints (wire.go), and the handler each running sandbox's
// supervisor serves on that sandbox's own socket, for what is addressed to a running sandbox:
// run a program, read and write a file, send a request to a port inside.
package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
)

// Sandbox is one running sandbox.
type Sandbox interface {
	Exec(ctx context.Context, req core.ExecRequest) (core.ExecResult, error)
	ReadFile(ctx context.Context, path string) ([]byte, error)
	WriteFile(ctx context.Context, path string, data []byte, mode uint32) error
	// Forward opens a stream to a TCP port on the sandbox's loopback interface.
	Forward(ctx context.Context, port int) (io.ReadWriteCloser, error)
}

// conn dresses a stream as a net.Conn for the HTTP transport, which only reads, writes and closes it.
type conn struct{ io.ReadWriteCloser }

func (conn) LocalAddr() net.Addr              { return &net.UnixAddr{Name: "kekkai", Net: "unix"} }
func (conn) RemoteAddr() net.Addr             { return &net.UnixAddr{Name: "sandbox", Net: "unix"} }
func (conn) SetDeadline(time.Time) error      { return nil }
func (conn) SetReadDeadline(time.Time) error  { return nil }
func (conn) SetWriteDeadline(time.Time) error { return nil }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	status, code := Code(err)
	writeJSON(w, status, map[string]string{"error": err.Error(), "code": code})
}

// New serves one sandbox: POST /exec, GET and PUT /files?path=&mode=, and
// /ports/{port}/{path...}, which passes any HTTP request to a port inside and streams the
// answer back, upgrades (WebSocket) included.
func New(sandbox Sandbox) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /exec", func(w http.ResponseWriter, r *http.Request) {
		var req core.ExecRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*core.MaxStdinBytes))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid JSON body: " + err.Error(), "code": "invalid"})
			return
		}
		req, err := req.Normalize()
		if err != nil {
			fail(w, err)
			return
		}
		result, err := sandbox.Exec(r.Context(), req)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, result)
	})
	mux.HandleFunc("GET /files", func(w http.ResponseWriter, r *http.Request) {
		data, err := sandbox.ReadFile(r.Context(), r.URL.Query().Get("path"))
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("PUT /files", func(w http.ResponseWriter, r *http.Request) {
		mode := uint64(0o644)
		if text := r.URL.Query().Get("mode"); text != "" {
			var err error
			if mode, err = strconv.ParseUint(text, 8, 32); err != nil || mode > 0o777 {
				writeJSON(w, 400, map[string]string{"error": "mode must be octal permission bits", "code": "invalid"})
				return
			}
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, core.MaxFileBytes))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": "file is larger than 8 MiB", "code": "invalid"})
			return
		}
		if err := sandbox.WriteFile(r.Context(), r.URL.Query().Get("path"), data, uint32(mode)); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	ports := func(w http.ResponseWriter, r *http.Request) {
		number, path, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/ports/"), "/")
		port, err := strconv.Atoi(number)
		if err != nil || port < 1 || port > 65535 {
			writeJSON(w, 400, map[string]string{"error": "port must be 1..65535", "code": "invalid"})
			return
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(out *httputil.ProxyRequest) {
				out.Out.URL.Scheme, out.Out.URL.Host = "http", "sandbox"
				// The path is the program's own, as it was sent: an escaped slash stays escaped.
				out.Out.URL.RawPath = "/" + path
				if out.Out.URL.Path, err = url.PathUnescape(out.Out.URL.RawPath); err != nil {
					out.Out.URL.Path, out.Out.URL.RawPath = out.Out.URL.RawPath, ""
				}
				out.Out.Host = r.Host
			},
			Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				stream, err := sandbox.Forward(ctx, port)
				if err != nil {
					return nil, err
				}
				if c, ok := stream.(net.Conn); ok {
					return c, nil
				}
				return conn{stream}, nil
			}},
			FlushInterval: -1,
			ErrorHandler:  func(w http.ResponseWriter, _ *http.Request, err error) { fail(w, err) },
		}
		proxy.ServeHTTP(w, r)
	}
	// Not a route of the mux: it would redirect a path it finds untidy, and this path is the
	// program's own business.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ports/") {
			ports(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
