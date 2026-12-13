package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"

	"github.com/habituallyidle/kekkai/internal/adapters/acpbridge"
	"github.com/habituallyidle/kekkai/internal/adapters/guestrpc"
	"github.com/habituallyidle/kekkai/internal/app"
	"github.com/habituallyidle/kekkai/internal/core"
)

// acpReady is what the agent's terminal prints once it is a plain pipe: what comes after it is
// the agent's.
const acpReady = "KEKKAI-ACP-READY"

// ACP joins this process's input and output to the ACP agent of the sandbox name, started
// first when it is stopped or asleep. The agent runs on a terminal of the guest's, made a plain
// pipe (raw, no echo) before the agent starts; what it writes to standard error goes to a log
// in its home, not into the protocol.
func (a agents) ACP(name string) (any, error) {
	id, view, err := a.view(name)
	if err != nil {
		return nil, err
	}
	command, err := a.policy.Agent(view.Spec.Image)
	if err != nil {
		return nil, err
	}
	if view.Phase != "running" {
		if err := a.e.locked(func(svc *app.Service) error { _, err := svc.Start(context.Background(), id); return err }); err != nil {
			return nil, err
		}
	}
	script := "stty raw -echo && echo " + acpReady + ` && exec sh -c "$0" 2>>"$HOME/.acp.log"`
	terminal, err := guestrpc.New(a.e.host.Dial).Terminal(context.Background(), id, core.TerminalRequest{Argv: []string{"sh", "-c", script, command}})
	if err != nil {
		return nil, err
	}
	defer func() { _ = terminal.Close() }()
	agent := bufio.NewReader(terminal)
	for { // what the terminal printed before it was a pipe is not the agent's
		line, err := agent.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("the agent's terminal ended before it was ready: %w", err)
		}
		if strings.TrimRight(line, "\r\n") == acpReady {
			break
		}
	}
	go func() {
		_, _ = io.Copy(terminal, os.Stdin)
		_ = terminal.Close() // the client is gone: so is the agent
	}()
	if _, err := io.Copy(os.Stdout, agent); err != nil {
		return nil, err
	}
	return exit(0), nil
}

// acpClient is `kekkai acp MCP...`: an ACP agent for a client such as T3 Code, on this command's
// input and output, whose sessions run in sandboxes. MCP is the command that runs `kekkai mcp`
// with its policy, here or over ssh (`ssh HOST kekkai-mcp`), as in an MCP client's
// configuration. A session's project folder is cloned into the sandbox named after its
// repository, from its git remote origin, at the folder's branch; the work comes back the way
// it leaves any sandbox, pushed.
func acpClient(mcp []string) error {
	if len(mcp) == 0 {
		return fmt.Errorf("%w: acp MCP...: the command that runs kekkai mcp, such as ssh HOST kekkai-mcp", core.ErrInvalid)
	}
	open := func(ctx context.Context, cwd string) (io.ReadWriteCloser, string, error) {
		p, err := project(ctx, cwd)
		if err != nil {
			return nil, "", err
		}
		if _, err := mcpCall(ctx, mcp, "create", map[string]any{"name": p.sandbox}); err != nil {
			return nil, "", fmt.Errorf("the sandbox %s: %w", p.sandbox, err)
		}
		ran, err := mcpCall(ctx, mcp, "run", map[string]any{"name": p.sandbox, "command": p.checkout(), "timeout_seconds": 600})
		if err != nil {
			return nil, "", fmt.Errorf("the clone in %s: %w", p.sandbox, err)
		}
		var result struct {
			ExitCode int    `json:"exit_code"`
			Stderr   string `json:"stderr"`
		}
		if err := json.Unmarshal(ran, &result); err != nil || result.ExitCode != 0 {
			return nil, "", fmt.Errorf("the clone of %s in %s: %s", p.remote, p.sandbox, strings.TrimSpace(result.Stderr))
		}
		cmd := exec.Command(mcp[0], append(append([]string{}, mcp[1:]...), "acp", p.sandbox)...)
		cmd.Stderr = os.Stderr
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, "", err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, "", err
		}
		if err := cmd.Start(); err != nil {
			return nil, "", err
		}
		return &process{cmd: cmd, in: in, out: out}, p.dir, nil
	}
	return acpbridge.New(open, version()).Serve(context.Background(), os.Stdin, os.Stdout)
}

// version is this build's, from its module information.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "dev"
}

// process is an agent's connection: a command's input and output, and the command ended when it
// is closed.
type process struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out io.ReadCloser
}

func (p *process) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *process) Write(b []byte) (int, error) { return p.in.Write(b) }
func (p *process) Close() error {
	_ = p.in.Close()
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
	}
	return p.cmd.Wait()
}

// mcpCall is one tool of `kekkai mcp`, called through its call command; its result.
func mcpCall(ctx context.Context, mcp []string, tool string, arguments any) (json.RawMessage, error) {
	input, _ := json.Marshal(arguments)
	cmd := exec.CommandContext(ctx, mcp[0], append(append([]string{}, mcp[1:]...), "call", tool)...)
	cmd.Stdin = bytes.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var failure struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(out, &failure) == nil && failure.Error != "" {
		return nil, errors.New(failure.Error)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w %s", strings.Join(mcp, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// projectFolder is a client's folder as a sandbox has it.
type projectFolder struct {
	sandbox string // named after the repository
	dir     string // the folder in the sandbox
	remote  string // what it is cloned from
	branch  string // what it has checked out; empty: the remote's default
}

var notName = regexp.MustCompile(`[^a-z0-9]+`)

// sandboxName is a name a sandbox may have, made of s.
func sandboxName(s string) string {
	name := strings.Trim(notName.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(name) > 40 {
		name = strings.TrimRight(name[:40], "-")
	}
	if name == "" {
		name = "project"
	}
	return name
}

// project is the folder cwd of the client's machine as a sandbox has it: its repository's
// sandbox, and there, a folder named as the work tree is.
func project(ctx context.Context, cwd string) (projectFolder, error) {
	git := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", cwd}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	top, err := git("rev-parse", "--show-toplevel")
	if err != nil {
		return projectFolder{}, fmt.Errorf("%s is in no git repository: a sandbox gets a project by cloning it", cwd)
	}
	remote, err := git("remote", "get-url", "origin")
	if err != nil || remote == "" {
		return projectFolder{}, fmt.Errorf("%s has no git remote origin: a sandbox gets a project by cloning it", top)
	}
	common, err := git("rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return projectFolder{}, err
	}
	branch, _ := git("branch", "--show-current")
	repository := filepath.Base(filepath.Dir(common)) // the main work tree's folder, a worktree's too
	return projectFolder{
		sandbox: sandboxName(repository),
		dir:     "/work/" + sandboxName(filepath.Base(top)),
		remote:  httpsRemote(remote),
		branch:  branch,
	}, nil
}

var scpRemote = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)

// httpsRemote is remote over https: a sandbox has no ssh key, and a token for https when it is
// given one.
func httpsRemote(remote string) string {
	if rest, ok := strings.CutPrefix(remote, "ssh://"); ok {
		if at := strings.Index(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		host, path, _ := strings.Cut(rest, "/")
		host, _, _ = strings.Cut(host, ":") // an ssh port is no https port
		return "https://" + host + "/" + path
	}
	if !strings.Contains(remote, "://") {
		if m := scpRemote.FindStringSubmatch(remote); m != nil {
			return "https://" + m[1] + "/" + m[2]
		}
	}
	return remote
}

// checkout is the shell script that clones the project into its folder once, and checks out its
// branch: the remote's when it has one, else a new one from what was cloned. With $GH_TOKEN,
// git uses it for GitHub over https, to clone and to push.
func (p projectFolder) checkout() string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	script := `set -e
if [ -n "$GH_TOKEN" ]; then git config --global credential.https://github.com.helper '!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f'; fi
if [ ! -d ` + q(p.dir) + `/.git ]; then git clone -q ` + q(p.remote) + ` ` + q(p.dir) + `; fi
cd ` + q(p.dir) + `
git fetch -q origin || true
`
	if p.branch != "" {
		script += `git checkout -q ` + q(p.branch) + ` 2>/dev/null || git checkout -q -b ` + q(p.branch) + "\n"
	}
	return script
}
