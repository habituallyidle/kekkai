package guest

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
)

// capped keeps the first limit bytes written to it and remembers whether more arrived.
type capped struct {
	mu        sync.Mutex
	data      []byte
	limit     int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.limit - len(c.data); room >= len(p) {
		c.data = append(c.data, p...)
	} else {
		if room > 0 {
			c.data = append(c.data, p[:room]...)
		}
		c.truncated = true
	}
	return len(p), nil // never block the program on a full buffer
}

// environment is what a program starts with: nothing the agent itself holds is inherited. Of
// the given sets a later one wins: the sandbox's own first, then what one call asks for.
func environment(cfg Config, sets ...map[string]string) []string {
	env := []string{"PATH=" + cfg.Path, "HOME=" + cfg.Home, "LANG=C.UTF-8"}
	if cfg.Proxy != "" {
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			env = append(env, name+"="+cfg.Proxy)
		}
		// Node reads the variables above only when told to.
		env = append(env, "NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1", "NODE_USE_ENV_PROXY=1")
	}
	for _, set := range sets {
		for key, value := range set {
			if key != "" && !strings.ContainsAny(key, "=\x00") && !strings.ContainsRune(value, 0) {
				env = append(env, key+"="+value)
			}
		}
	}
	return env
}

// dir is where a program starts: where it asked to, or the home.
func (cfg Config) dir(cwd string) string {
	if cwd == "" {
		cwd = cfg.Home
	}
	if cfg.Root != "" {
		return filepath.Join(cfg.Root, cwd)
	}
	return cwd
}

func locate(program string, cfg Config) string {
	if !strings.ContainsRune(program, '/') {
		if found, err := lookPath(program, cfg.Path); err == nil {
			return found
		}
	}
	return program
}

// run executes one program to completion or timeout. The program gets a fresh environment:
// nothing the agent itself holds is inherited.
func run(req core.ExecRequest, cfg Config, sandbox map[string]string) core.ExecResult {
	env, program := environment(cfg, sandbox, req.Env), locate(req.Argv[0], cfg)
	stdout, stderr := &capped{limit: core.MaxOutputBytes}, &capped{limit: core.MaxOutputBytes}
	cmd := &exec.Cmd{Path: program, Args: req.Argv, Dir: cfg.dir(req.Cwd), Env: env, Stdin: strings.NewReader(req.Stdin), Stdout: stdout, Stderr: stderr}
	attr := procAttr(cfg)
	if req.Root {
		attr.Credential = nil // the daemon's own user: root, as PID 1 runs it
	}
	cmd.SysProcAttr = attr
	// A grandchild that keeps the pipes open must not hold the answer back for ever.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		code := 126
		if errors.Is(err, os.ErrNotExist) {
			code = 127
		}
		return core.ExecResult{ExitCode: &code, Stderr: "kekkai: cannot run " + req.Argv[0] + ": " + err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	result := core.ExecResult{}
	var err error
	select {
	case err = <-done:
	case <-time.After(time.Duration(req.TimeoutSeconds) * time.Second):
		result.TimedOut = true
		// The program leads its own process group, so this reaches what it spawned too.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		err = <-done
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // leftovers of a program that exited
	result.Stdout, result.Stderr = string(stdout.data), string(stderr.data)
	result.Truncated = stdout.truncated || stderr.truncated
	if state := cmd.ProcessState; state != nil && state.Exited() && !result.TimedOut {
		code := state.ExitCode()
		result.ExitCode = &code
	}
	_ = err
	return result
}

func lookPath(name, path string) (string, error) {
	for _, dir := range filepath.SplitList(path) {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", os.ErrNotExist
}
