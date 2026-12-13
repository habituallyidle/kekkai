// Package guest is the agent that runs inside a sandbox. It answers the host over one stream
// listener: run a program, with or without a terminal, read a file, write a file, shut down.
// It knows nothing about who uses the sandbox or why.
package guest

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
)

// Protocol is the version of the routes below.
const Protocol = 1

type Config struct {
	// Root, when set, is where file paths and the working directory are resolved. It is for
	// running the agent directly on a development machine; inside a VM it is empty.
	Root string
	// Home is the default working directory and HOME of programs.
	Home string
	// Path is the PATH given to programs.
	Path string
	// UID and GID programs run as, and that own written files. Negative keeps the agent's own.
	UID, GID int
	// Token, when set, must be presented as a bearer token. Used on TCP only.
	Token string
	// Proxy, when set, is the URL of the HTTP proxy programs are told to use. It is the only
	// way out of a sandbox that has egress.
	Proxy string
	// Shutdown ends the sandbox. It is called after the answer has been sent.
	Shutdown func()
}

type server struct {
	cfg     Config
	once    sync.Mutex
	started bool        // the workload has been started in this boot
	running *os.Process // the workload, while it runs
	given   bool        // the sandbox's environment has been given in this boot
	env     map[string]string
}

// notGiven is the answer to a program asked for before the sandbox's environment was given.
const notGiven = "the sandbox is still starting: its environment has not been given"

// environment is the sandbox's own: what its spec says every program starts with. Until it has
// been given no program is started, so none runs without it; the answer says so (409).
func (s *server) environment(w http.ResponseWriter) (env map[string]string, given bool) {
	s.once.Lock()
	defer s.once.Unlock()
	if !s.given {
		writeJSON(w, 409, map[string]string{"error": notGiven})
	}
	return s.env, s.given
}

// setEnv takes the sandbox's environment, which may be empty. It is given once per boot, so no
// program can change it for the next.
func (s *server) setEnv(w http.ResponseWriter, r *http.Request) {
	var env map[string]string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, core.MaxEnvBytes)).Decode(&env); err != nil {
		writeJSON(w, 400, map[string]string{"error": "env needs an object of names and values"})
		return
	}
	s.once.Lock()
	defer s.once.Unlock()
	if s.given {
		writeJSON(w, 409, map[string]string{"error": "the environment was already given"})
		return
	}
	s.given, s.env = true, env
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// Serve answers requests on l until it is closed.
func Serve(l net.Listener, cfg Config) error {
	s := &server{cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "protocol": Protocol})
	})
	mux.HandleFunc("POST /exec", s.exec)
	mux.HandleFunc("GET /files", s.read)
	mux.HandleFunc("PUT /files", s.write)
	mux.HandleFunc("POST /sync", func(w http.ResponseWriter, _ *http.Request) {
		syscall.Sync()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("PUT /clock", func(w http.ResponseWriter, r *http.Request) {
		var clock struct {
			UnixNanos int64 `json:"unixNanos"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&clock); err != nil || clock.UnixNanos <= 0 {
			writeJSON(w, 400, map[string]string{"error": "clock needs unixNanos"})
			return
		}
		// On a development machine the agent shares the machine's clock, which is not its to set.
		if cfg.Root == "" {
			if err := setClock(clock.UnixNanos); err != nil {
				writeJSON(w, 500, map[string]string{"error": "cannot set the clock: " + err.Error()})
				return
			}
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("PUT /env", s.setEnv)
	mux.HandleFunc("POST /workload", s.workload)
	mux.HandleFunc("GET /terminal", s.terminal)
	mux.HandleFunc("GET /forward", forward)
	mux.HandleFunc("POST /shutdown", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]bool{"ok": true})
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// A workload is told first and given time to finish what it holds: its exit ends the
		// sandbox. One that does not listen is ended with the sandbox.
		wait := 50 * time.Millisecond
		s.once.Lock()
		if s.running != nil {
			_ = syscall.Kill(-s.running.Pid, syscall.SIGTERM) // its whole group: a shell and what it waits on
			wait = core.WorkloadGraceSeconds * time.Second
		}
		s.once.Unlock()
		if cfg.Shutdown != nil {
			go func() { time.Sleep(wait); cfg.Shutdown() }()
		}
	})
	srv := &http.Server{Handler: s.auth(mux), ReadHeaderTimeout: 15 * time.Second}
	return srv.Serve(l)
}

// forward turns the connection into a raw stream to a TCP port on the sandbox's loopback
// interface, where a program inside listens. Only loopback: the agent is not a way to reach
// anything else.
func forward(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.URL.Query().Get("port"))
	if err != nil || port < 1 || port > 65535 {
		writeJSON(w, 400, map[string]string{"error": "port must be 1..65535"})
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": "nothing listens on port " + strconv.Itoa(port)})
		return
	}
	defer func() { _ = target.Close() }()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, 500, map[string]string{"error": "cannot take over the connection"})
		return
	}
	conn, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"); err != nil || buffered.Flush() != nil {
		return
	}
	go func() {
		_, _ = io.Copy(target, buffered)
		if half, ok := target.(*net.TCPConn); ok {
			_ = half.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, target)
}

func (s *server) auth(next http.Handler) http.Handler {
	if s.cfg.Token == "" {
		return next
	}
	want := []byte("Bearer " + s.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) exec(w http.ResponseWriter, r *http.Request) {
	var req core.ExecRequest
	body := http.MaxBytesReader(w, r.Body, 2*core.MaxStdinBytes)
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid exec request"})
		return
	}
	req, err := req.Normalize()
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if env, given := s.environment(w); given {
		writeJSON(w, 200, run(req, s.cfg, env))
	}
}

// resolve maps a path from a request to a path on this filesystem.
func (s *server) resolve(path string) (string, error) {
	if !strings.HasPrefix(path, "/") || strings.ContainsRune(path, 0) {
		return "", errors.New("path must be absolute")
	}
	clean := filepath.Clean(path)
	if s.cfg.Root != "" {
		return filepath.Join(s.cfg.Root, clean), nil
	}
	return clean, nil
}

func (s *server) read(w http.ResponseWriter, r *http.Request) {
	path, err := s.resolve(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		writeJSON(w, 404, map[string]string{"error": "file not found"})
		return
	case err != nil || !info.Mode().IsRegular():
		writeJSON(w, 400, map[string]string{"error": "not a regular file"})
		return
	case info.Size() > core.MaxFileBytes:
		writeJSON(w, 413, map[string]string{"error": "file too large"})
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "read failed"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

func (s *server) write(w http.ResponseWriter, r *http.Request) {
	path, err := s.resolve(r.URL.Query().Get("path"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	mode := os.FileMode(0o644)
	if text := r.URL.Query().Get("mode"); text != "" {
		bits, err := strconv.ParseUint(text, 8, 32)
		if err != nil || bits > 0o777 {
			writeJSON(w, 400, map[string]string{"error": "mode must be octal permission bits"})
			return
		}
		mode = os.FileMode(bits)
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, core.MaxFileBytes+1))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid body"})
		return
	}
	if len(data) > core.MaxFileBytes {
		writeJSON(w, 413, map[string]string{"error": "file too large"})
		return
	}
	if err := s.writeFile(path, data, mode); err != nil {
		writeJSON(w, 500, map[string]string{"error": "write failed"})
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// writeFile replaces path atomically and gives it, and any directory it had to create, to the
// user programs run as.
func (s *server) writeFile(path string, data []byte, mode os.FileMode) error {
	var made []string
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(dir); err == nil || dir == "/" || dir == "." {
			break
		}
		made = append(made, dir)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".kekkai-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // a no-op once it has been renamed
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if s.cfg.UID >= 0 {
		for _, p := range append(made, tmp.Name()) {
			if err := os.Chown(p, s.cfg.UID, s.cfg.GID); err != nil {
				return err
			}
		}
	}
	return os.Rename(tmp.Name(), path)
}
