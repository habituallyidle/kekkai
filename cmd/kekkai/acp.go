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

// acpClient is `kekkai acp [-image IMAGE] [-secret NAME]... MCP...`: an ACP agent for a client
// such as T3 Code, on this command's input and output, whose sessions run in sandboxes with the
// image's agent (the policy's default without -image), given each -secret as well as the image's
// own (GH_TOKEN, for a private repository). MCP is the command that runs `kekkai mcp` with its policy,
// here or over ssh (`ssh HOST kekkai-mcp`), as in an MCP client's configuration. A session's
// project folder is opened as Rex and agents over MCP open one (the tool open): the sandbox of its
// repository at its branch, cloned from its git remote origin; the work comes back the way it
// leaves any sandbox, pushed.
// closeClient is `kekkai close MCP...`, run in a project's folder (T3 Code runs it when a thread
// settles): the tool close for its repository at its branch, and a line for each sandbox closed.
func closeClient(mcp []string) error {
	if len(mcp) == 0 || strings.HasPrefix(mcp[0], "-") {
		return fmt.Errorf("%w: close MCP...: MCP is the command that runs kekkai mcp, such as ssh HOST kekkai-mcp", core.ErrInvalid)
	}
	ctx := context.Background()
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	remote, branch, err := project(ctx, cwd)
	if err != nil {
		return err
	}
	answer, err := mcpCall(ctx, mcp, "close", map[string]any{"remote": remote, "branch": branch})
	if err != nil {
		return err
	}
	var closed []struct{ Name, Phase, Why string }
	if err := json.Unmarshal(answer, &closed); err != nil {
		return fmt.Errorf("kekkai mcp answered %s", answer)
	}
	if len(closed) == 0 {
		fmt.Printf("%s at %s has no sandbox\n", remote, branch)
	}
	for _, c := range closed {
		fmt.Printf("%s: %s\n", c.Name, c.Phase)
		if c.Why != "" {
			fmt.Println("  " + strings.ReplaceAll(c.Why, "\n", "\n  "))
		}
	}
	return nil
}

// acpArgs is acp's -image and -secrets, in any order, and the MCP command after them.
func acpArgs(args []string) (image string, secrets []string, mcp []string, err error) {
	for len(args) >= 2 && (args[0] == "-image" || args[0] == "-secret") {
		if args[0] == "-image" {
			image = args[1]
		} else {
			secrets = append(secrets, args[1])
		}
		args = args[2:]
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, nil, fmt.Errorf("%w: acp [-image IMAGE] [-secret NAME]... MCP...: MCP is the command that runs kekkai mcp, "+
			"such as ssh HOST kekkai-mcp", core.ErrInvalid)
	}
	return image, secrets, args, nil
}

func acpClient(args []string) error {
	image, secrets, mcp, err := acpArgs(args)
	if err != nil {
		return err
	}
	open := func(ctx context.Context, cwd string) (io.ReadWriteCloser, string, error) {
		remote, branch, err := project(ctx, cwd)
		if err != nil {
			return nil, "", err
		}
		answer, err := mcpCall(ctx, mcp, "open", map[string]any{"remote": remote, "branch": branch, "image": image, "secrets": secrets})
		if err != nil {
			return nil, "", fmt.Errorf("the sandbox for %s: %w", remote, err)
		}
		var opened struct {
			Name string `json:"name"`
			Dir  string `json:"dir"`
		}
		if err := json.Unmarshal(answer, &opened); err != nil || opened.Name == "" || opened.Dir == "" {
			return nil, "", fmt.Errorf("the sandbox for %s: kekkai mcp answered %s", remote, answer)
		}
		cmd := exec.Command(mcp[0], append(append([]string{}, mcp[1:]...), "acp", opened.Name)...)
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
		return &process{cmd: cmd, in: in, out: out}, opened.Dir, nil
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

// project is the repository of the client's folder cwd, as its git remote origin has it, and the
// branch the folder has checked out ("" when none).
func project(ctx context.Context, cwd string) (remote, branch string, err error) {
	git := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", cwd}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	top, err := git("rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", fmt.Errorf("%s is in no git repository: a sandbox gets a project by cloning it", cwd)
	}
	remote, err = git("remote", "get-url", "origin")
	if err != nil || remote == "" {
		return "", "", fmt.Errorf("%s has no git remote origin: a sandbox gets a project by cloning it", top)
	}
	branch, _ = git("branch", "--show-current")
	return remote, branch, nil
}
