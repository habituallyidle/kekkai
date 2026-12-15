package test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"
)

// agentHost is a host with a policy for `kekkai mcp`: two sandboxes at most, an image whose
// session program keeps its prompt and what is typed in a file, and an ssh server stand-in, and
// an image "shell" whose ssh server is one.
type agentHost struct {
	host
	policy    string
	port      int
	keys      string // the file of keys the ssh servers let in
	shellPort int
}

func newAgentHost(t *testing.T) agentHost {
	h := newHost(t, "-memory-mib", "2048")
	bin := filepath.Join(h.dir, "bin")
	if err := errors.Join(os.Mkdir(bin, 0o755), os.Mkdir(filepath.Join(h.dir, "home"), 0o755)); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) string {
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// The session: what an agent was started on, and what was typed to it, is its screen.
	session := write("session", `#!/bin/sh
screen=$HOME/screen
case $1 in
  start) [ ! -e "$screen" ] || { echo "a session already runs" >&2; exit 3; }; { echo "started in ${2:-home}:"; cat; echo; } > "$screen" ;;
  screen) cat "$screen" ;;
  send) cat >> "$screen"; echo >> "$screen" ;;
esac
`)
	// Where sshd would be: greets, answers one line, hangs up.
	server := write("server", `#!/usr/bin/env python3
import os, socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(os.environ["SSH_PORT"]))); s.listen()
while True:
    c, _ = s.accept(); c.sendall(b"SSH-2.0-stand-in\r\n"); f = c.makefile("rb"); c.sendall(b"got " + f.readline()); f.close(); c.close()
`)
	keys := filepath.Join(h.dir, "authorized_keys")
	if err := os.WriteFile(keys, []byte("ssh-ed25519 AAAA someone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port, shellPort := freePort(), freePort() // the local driver's sandboxes share this machine's ports
	policy := filepath.Join(h.dir, "policy.toml")
	text := fmt.Sprintf(`prefix = "cc-"
max_sandboxes = 2
default_image = "agent"
instructions = "Sandboxes for this test."

[images.agent]
about = "a test machine"
session = %q
mem_mib = 256
max_mem_mib = 512
vcpus = 1
max_vcpus = 2
secrets = ["A_SECRET", "ANOTHER"]
default_secrets = ["A_SECRET"]
env = { HOME = %q }

[images.agent.ssh]
program = %q
port = %d
user = "agent"
authorized_keys = %q

[images.shell]
about = "a machine with an ssh server"
mem_mib = 256
max_mem_mib = 512
vcpus = 1
max_vcpus = 1

[images.shell.ssh]
program = %q
port = %d
user = "agent"
authorized_keys = %q
`, session, filepath.Join(h.dir, "home"), server, port, keys, sshdBin, shellPort, keys)
	if err := os.WriteFile(policy, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return agentHost{h, policy, port, keys, shellPort}
}

func freePort() int {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer func() { _ = probe.Close() }()
	return probe.Addr().(*net.TCPAddr).Port
}

// mcpEnv is the environment of `kekkai mcp`: where the secrets it offers are.
var mcpEnv = append(os.Environ(), "A_SECRET=s3cret", "ANOTHER=0ther", "NOT_OFFERED=private")

// call runs one tool through `kekkai mcp call` and returns its answer, or its error.
func (h agentHost) call(tool string, arguments any) (any, string) {
	h.t.Helper()
	data, _ := json.Marshal(arguments)
	cmd := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "call", tool)
	cmd.Stdin, cmd.Env = bytes.NewReader(data), mcpEnv
	out, err := cmd.Output()
	var answer any
	if json.Unmarshal(out, &answer) != nil {
		h.t.Fatalf("mcp call %s: %v %q", tool, err, out)
	}
	if err != nil {
		said, _ := answer.(map[string]any)["error"].(string)
		if code := answer.(map[string]any)["code"]; code != "invalid" && strings.HasPrefix(said, "refused") {
			h.t.Fatalf("mcp call %s: a refusal with the code %v", tool, code)
		}
		return nil, said
	}
	return answer, ""
}

func (h agentHost) ok(tool string, arguments any) any {
	h.t.Helper()
	answer, refused := h.call(tool, arguments)
	if refused != "" {
		h.t.Fatalf("%s %v: %s", tool, arguments, refused)
	}
	return answer
}

func (h agentHost) refused(words, tool string, arguments any) {
	h.t.Helper()
	if _, refused := h.call(tool, arguments); !strings.Contains(refused, words) {
		h.t.Fatalf("%s %v: wanted a refusal saying %q, got %q", tool, arguments, words, refused)
	}
}

func field(answer any, key string) any { return answer.(map[string]any)[key] }

func TestMCPSandboxFromMakingToDestroying(t *testing.T) {
	h := newAgentHost(t)
	made := h.ok("create", map[string]any{"name": "one"})
	if field(made, "name") != "one" || field(made, "phase") != "running" || fmt.Sprint(field(made, "given")) != "[A_SECRET]" {
		t.Fatalf("made: %v", made)
	}
	if h.phase("cc-one") != "running" {
		t.Fatal("the sandbox is not Kekkai's cc-one")
	}
	if again := h.ok("create", map[string]any{"name": "one"}); field(again, "phase") != "running" {
		t.Fatalf("the same again: %v", again)
	}
	h.refused("destroy it and create it again", "create", map[string]any{"name": "one", "mem_mib": 512})
	h.refused("destroy it and create it again", "create", map[string]any{"name": "one", "secrets": []string{"ANOTHER"}})
	// The secret is in the sandbox and in no answer; what was not asked for is not there.
	ran := h.ok("run", map[string]any{"name": "one", "command": `echo "$A_SECRET/${ANOTHER:-}/${NOT_OFFERED:-}"`})
	if field(ran, "stdout") != "s3cret//\n" || field(ran, "exit_code") != 0.0 {
		t.Fatalf("run: %v", ran)
	}
	listed := h.ok("sandboxes", nil)
	if seen := fmt.Sprint(listed, made, h.ok("offer", nil)); strings.Contains(seen, "s3cret") || !strings.Contains(seen, "one") {
		t.Fatalf("answers: %s", seen)
	}
	if ran := h.ok("run", map[string]any{"name": "one", "command": "cat; exit 3", "stdin": "in"}); field(ran, "stdout") != "in" || field(ran, "exit_code") != 3.0 {
		t.Fatalf("stdin and exit code: %v", ran)
	}
	if ran := h.ok("run", map[string]any{"name": "one", "command": "seq 1 20000"}); !strings.HasPrefix(field(ran, "stdout").(string), "[") || !strings.HasSuffix(field(ran, "stdout").(string), "19999\n20000\n") {
		t.Fatalf("long output is its end: %.80v", field(ran, "stdout"))
	}
	h.ok("write_file", map[string]any{"name": "one", "path": "/tmp/notes/a.txt", "content": "héllo\n"})
	if text := h.ok("read_file", map[string]any{"name": "one", "path": "/tmp/notes/a.txt"}); text != "héllo\n" {
		t.Fatalf("read: %q", text)
	}
	h.refused("mode is three octal digits", "write_file", map[string]any{"name": "one", "path": "/tmp/x", "content": "", "mode": "9"})
	h.ok("write_file", map[string]any{"name": "one", "path": "/tmp/long.txt", "content": strings.Repeat("x", 200_001)})
	h.refused("read a part", "read_file", map[string]any{"name": "one", "path": "/tmp/long.txt"})
	// The local driver runs commands on this machine, with the sandbox's root as "/" for files only.
	h.ok("run", map[string]any{"name": "one", "command": `printf '\377' > bin`, "cwd": "/"})
	h.refused("is not text", "read_file", map[string]any{"name": "one", "path": "/bin"})
	h.refused("there is no file /nothing", "read_file", map[string]any{"name": "one", "path": "/nothing"})
	if stopped := h.ok("stop", map[string]any{"name": "one"}); field(stopped, "phase") != "stopped" {
		t.Fatalf("stop: %v", stopped)
	}
	h.refused("not running", "run", map[string]any{"name": "one", "command": "true"})
	if started := h.ok("start", map[string]any{"name": "one"}); field(started, "phase") != "running" {
		t.Fatalf("start: %v", started)
	}
	h.ok("destroy", map[string]any{"name": "one"})
	if listed := h.ok("sandboxes", nil); fmt.Sprint(listed) != "[]" {
		t.Fatalf("after destroy: %v", listed)
	}
	h.refused("not a repository", "open", map[string]any{"remote": "https://me:token@github.com/me/app"})
	h.refused("not a repository", "close", map[string]any{"remote": "file:///srv/app.git"})
	h.refused("no tool", "nothing", nil)
	h.refused("unknown field", "create", map[string]any{"name": "x", "colour": "red"})
}

func TestMCPOthersSandboxesAreOutOfReach(t *testing.T) {
	h := newAgentHost(t)
	h.host.ok("create", "run-other", small)
	h.host.ok("start", "run-other")
	if listed := h.ok("sandboxes", nil); fmt.Sprint(listed) != "[]" {
		t.Fatalf("listed: %v", listed)
	}
	for _, name := range []string{"../run-other", "run_other", ""} {
		h.refused("a name is", "destroy", map[string]any{"name": name})
	}
	h.ok("destroy", map[string]any{"name": "run-other"}) // that is cc-run-other, which is not there
	h.refused("not found", "run", map[string]any{"name": "other", "command": "true"})
	if h.phase("run-other") != "running" {
		t.Fatal("another's sandbox was touched")
	}
}

func TestMCPCallersAtOnceDoNotPassTheMost(t *testing.T) {
	h := newAgentHost(t)
	var made sync.WaitGroup
	results := make(chan bool, 6)
	for n := range 6 {
		made.Add(1)
		go func() {
			defer made.Done()
			_, refused := h.call("create", map[string]any{"name": "s" + strconv.Itoa(n)})
			results <- refused == ""
		}()
	}
	made.Wait()
	close(results)
	count := 0
	for ok := range results {
		if ok {
			count++
		}
	}
	if listed := h.ok("sandboxes", nil).([]any); count != 2 || len(listed) != 2 {
		t.Fatalf("%d made, %d listed", count, len(listed))
	}
}

func TestMCPTheAgentsSession(t *testing.T) {
	h := newAgentHost(t)
	h.ok("create", map[string]any{"name": "agent"})
	h.refused("No such file", "session_screen", map[string]any{"name": "agent"})
	if started := h.ok("session_start", map[string]any{"name": "agent", "prompt": "fix the test", "cwd": "/tmp"}); field(started, "started") != "agent" {
		t.Fatalf("start: %v", started)
	}
	h.refused("already runs", "session_start", map[string]any{"name": "agent"})
	h.ok("session_send", map[string]any{"name": "agent", "text": "and then this"})
	if screen := h.ok("session_screen", map[string]any{"name": "agent"}); screen != "started in /tmp:\nfix the test\nand then this\n" {
		t.Fatalf("screen: %q", screen)
	}
}

func TestMCPConnectStartsTheSandboxAndJoinsItsServer(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3 as the ssh server's stand-in")
	}
	h := newAgentHost(t)
	h.ok("create", map[string]any{"name": "door"})
	// The ssh server was given its port, the host's keys, and the ssh gateway's key, made for it.
	gatewayKey, err := os.ReadFile(filepath.Join(h.dir, "ssh", "client"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(gatewayKey)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%d ssh-ed25519 AAAA someone\n%s\n", h.port, ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if ran := h.ok("run", map[string]any{"name": "door", "command": `echo "$SSH_PORT $SSH_AUTHORIZED_KEYS"`}); field(ran, "stdout") != want {
		t.Fatalf("its environment: %q", field(ran, "stdout"))
	}
	if info, err := os.Stat(filepath.Join(h.dir, "ssh", "client")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the gateway's key: %v %v", info.Mode(), err)
	}
	h.ok("stop", map[string]any{"name": "door"})
	if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", h.port)); err == nil { // what answers next is the new boot's
		_ = c.Close()
		t.Fatal("the stopped sandbox's server still listens")
	}
	connect := func(name, input string) (string, string, error) {
		// A bound: a connect that should have been refused waits on the sandbox for good.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, append([]string{"-dir", h.dir, "mcp", "-policy", h.policy, "connect"}, strings.Fields(name)...)...)
		cmd.Stdin = strings.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		return string(out), stderr.String(), err
	}
	if out, stderr, err := connect("door", "hello\n"); err != nil || out != "SSH-2.0-stand-in\r\ngot hello\n" {
		t.Fatalf("through: %v %q %q", err, out, stderr)
	}
	// As ssh-config's ProxyCommand calls it: by the alias.
	if out, stderr, err := connect("-alias kk-door", "again\n"); err != nil || out != "SSH-2.0-stand-in\r\ngot again\n" {
		t.Fatalf("by the alias: %v %q %q", err, out, stderr)
	}
	if out, stderr, err := connect("-alias door", ""); err == nil || out != "" || !strings.Contains(stderr, "a name is") {
		t.Fatalf("an alias that is not one: %v %q %q", err, out, stderr)
	}
	// A host with a prefix of its own, beside others in one ssh config.
	if out, stderr, err := connect("-alias kk- kk-door", "kk\n"); err != nil || out != "SSH-2.0-stand-in\r\ngot kk\n" {
		t.Fatalf("by the alias, its prefix named: %v %q %q", err, out, stderr)
	}
	if out, stderr, err := connect("-alias nas- nas-door", "nas\n"); err != nil || out != "SSH-2.0-stand-in\r\ngot nas\n" {
		t.Fatalf("by an alias of another prefix: %v %q %q", err, out, stderr)
	}
	if out, stderr, err := connect("-alias nas- kk-door", ""); err == nil || out != "" || !strings.Contains(stderr, "a name is") {
		t.Fatalf("an alias of another host's prefix: %v %q %q", err, out, stderr)
	}
	if h.phase("cc-door") != "running" {
		t.Fatal("it was not started for the connection")
	}
	if err := os.Remove(filepath.Join(h.dir, "authorized_keys")); err != nil {
		t.Fatal(err)
	}
	h.refused("the keys the ssh server lets in", "create", map[string]any{"name": "locked-out"})
	if out, stderr, err := connect("../door", ""); err == nil || out != "" || !strings.Contains(stderr, "a name is") {
		t.Fatalf("a name that is not one: %v %q %q", err, out, stderr)
	}
}

// The protocol itself: what a client sees over standard input and output, and over HTTP with
// the token and without.
func TestMCPProtocol(t *testing.T) {
	h := newAgentHost(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil)
	check := func(how string, session *mcp.ClientSession) {
		t.Helper()
		listed, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		var names []string
		for _, tool := range listed.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if want := "close create destroy offer open read_file run sandboxes session_screen session_send session_start sleep start stop write_file"; strings.Join(names, " ") != want {
			t.Fatalf("%s: the tools are %v", how, names)
		}
		if got := session.InitializeResult().Instructions; got != "Sandboxes for this test." {
			t.Fatalf("%s: instructions %q", how, got)
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "create", Arguments: map[string]any{"name": "a", "vcpus": 9}})
		if err != nil || !result.IsError || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, "vcpus must be 1..2") {
			t.Fatalf("%s: a refusal is a tool's error: %v %+v", how, err, result)
		}
		result, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "offer"})
		if err != nil || result.IsError || !strings.Contains(result.Content[0].(*mcp.TextContent).Text, `"default_image":"agent"`) {
			t.Fatalf("%s: offer: %v %+v", how, err, result)
		}
	}

	command := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy)
	command.Env = mcpEnv
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		t.Fatal(err)
	}
	check("stdio", session)
	_ = session.Close()

	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	address := probe.Addr().String()
	_ = probe.Close()
	token := strings.Repeat("t", 40)
	server := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "-listen", address, "-path", "/kekkai/mcp")
	server.Env = append(slices.Clone(mcpEnv), "KEKKAI_MCP_TOKEN="+token)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Process.Signal(os.Interrupt); _ = server.Wait() })
	url := "http://" + address + "/kekkai/mcp"
	waitFor(t, "the server to listen", func() bool { c, err := net.Dial("tcp", address); return err == nil && c.Close() == nil })
	if response, err := http.Post(url, "application/json", strings.NewReader(`{}`)); err != nil || response.StatusCode != 401 {
		t.Fatalf("without the token: %v %v", err, response)
	}
	bearer := &http.Client{Transport: headers{"Authorization": "Bearer " + token}}
	session, err = client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url, HTTPClient: bearer}, nil)
	if err != nil {
		t.Fatal(err)
	}
	check("http", session)
	_ = session.Close()

	short := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "-listen", address)
	short.Env = append(os.Environ(), "KEKKAI_MCP_TOKEN=short")
	if out, err := short.Output(); err == nil || !strings.Contains(string(out), "32 or more") {
		t.Fatalf("a short token: %v %s", err, out)
	}
}

type headers map[string]string

func (h headers) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for key, value := range h {
		r.Header.Set(key, value)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestMCPAPolicyWithAMistakeIsNotServed(t *testing.T) {
	h := newHost(t)
	if out, err := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", "../examples/policy.toml", "call", "offer").Output(); err != nil {
		t.Fatalf("the example policy: %v %s", err, out)
	}
	for words, text := range map[string]string{
		"there is no colour": "prefix = \"cc-\"\nmax_sandboxes = 1\ndefault_image = \"a\"\ncolour = \"red\"\n[images.a]\nmem_mib = 256\nmax_mem_mib = 256\nvcpus = 1\nmax_vcpus = 1\n",
		"egress":             "prefix = \"cc-\"\nmax_sandboxes = 1\ndefault_image = \"a\"\n[images.a]\nmem_mib = 256\nmax_mem_mib = 256\nvcpus = 1\nmax_vcpus = 1\negress = [\"https://x\"]\n",
		"default_image":      "prefix = \"cc-\"\nmax_sandboxes = 1\ndefault_image = \"b\"\n[images.a]\nmem_mib = 256\nmax_mem_mib = 256\nvcpus = 1\nmax_vcpus = 1\n",
	} {
		policy := filepath.Join(h.dir, "policy.toml")
		_ = os.WriteFile(policy, []byte(text), 0o600)
		out, err := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", policy, "call", "offer").Output()
		if err == nil || !strings.Contains(string(out), words) {
			t.Errorf("%s: %v %s", words, err, out)
		}
	}
}

// The ssh gateway: a login named for a sandbox, with a key its image's file lists, is a login
// to the sandbox's own ssh server, which is started for it; anything else is not let in.
func TestMCPSSHGatewayLogsInToTheSandboxNamed(t *testing.T) {
	h := newAgentHost(t)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(private)
	file, _ := os.OpenFile(h.keys, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = file.Write(ssh.MarshalAuthorizedKey(key.PublicKey()))
	_ = file.Close()

	h.ok("create", map[string]any{"name": "gate", "image": "shell"})
	h.ok("stop", map[string]any{"name": "gate"})
	// The gateway and MCP over HTTP, from one process.
	addr, web := fmt.Sprintf("127.0.0.1:%d", freePort()), fmt.Sprintf("127.0.0.1:%d", freePort())
	gateway := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "-ssh", addr, "-listen", web)
	var log lockedBuffer // written by the process while the test reads it
	gateway.Stderr, gateway.Env = &log, append(slices.Clone(mcpEnv), "KEKKAI_MCP_TOKEN="+strings.Repeat("t", 32))
	if err := gateway.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- gateway.Wait() }()
	defer func() { _ = gateway.Process.Kill() }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the gateway does not listen: %s", log.String())
		}
	}
	login := func(name string, key ssh.Signer) (string, error) {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
		if err != nil {
			return "", err
		}
		defer func() { _ = client.Close() }()
		session, err := client.NewSession()
		if err != nil {
			return "", err
		}
		session.Stdin = strings.NewReader("through\n")
		out, err := session.Output("cat; echo $SSH_PORT")
		return string(out), err
	}
	if out, err := login("gate", key); err != nil || out != fmt.Sprintf("through\n%d\n", h.shellPort) {
		t.Fatalf("login: %v %q\n%s", err, out, log.String())
	}
	if h.phase("cc-gate") != "running" {
		t.Fatal("it was not started for the login")
	}
	if answer, err := http.Get("http://" + web + "/mcp"); err != nil || answer.StatusCode != http.StatusUnauthorized {
		t.Fatalf("MCP over HTTP beside the gateway: %v %v", answer, err)
	}
	if !strings.Contains(log.String(), "logged in to gate") {
		t.Fatalf("the log does not say who came in: %q", log.String())
	}
	// Only the sandbox named, by its caller's name, with a key its file lists.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	strangerKey, _ := ssh.NewSignerFromKey(stranger)
	for why, attempt := range map[string]struct {
		name string
		key  ssh.Signer
	}{"a key not listed": {"gate", strangerKey}, "Kekkai's id": {"cc-gate", key}, "no such sandbox": {"none", key}, "not a name": {"../gate", key}} {
		if _, err := login(attempt.name, attempt.key); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
			t.Errorf("%s: %v", why, err)
		}
	}
	// One stays logged in, at a program that does not end, when the gateway is told to stop.
	open, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "gate", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = open.Close() }()
	waiting, err := open.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := waiting.Start("sleep 60"); err != nil {
		t.Fatal(err)
	}
	// A key taken out of the file is out at once.
	if err := os.WriteFile(h.keys, []byte("ssh-ed25519 AAAA someone\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := login("gate", key); err == nil {
		t.Fatal("a key no longer listed logged in")
	}
	_ = gateway.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("told to stop: %v\n%s", err, log.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the gateway did not stop: it waits for its logins")
	}
	if err := open.Wait(); err == nil {
		t.Fatal("the login outlived the gateway")
	}
}

// ssh-config is the block that makes ssh kk-NAME a sandbox, through this host.
func TestMCPSSHConfig(t *testing.T) {
	h := newAgentHost(t)
	out, err := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "ssh-config", "ssh://me@nas:2222").Output()
	text := string(out)
	for _, words := range []string{"Host kk-*\n", "  User agent\n", "  ForwardAgent no\n", "  ForwardX11 no\n", "ProxyCommand ssh ssh://me@nas:2222 " + bin + " -dir " + h.dir + " mcp -policy " + h.policy + " connect -alias kk- %n\n"} {
		if err != nil || !strings.Contains(text, words) {
			t.Fatalf("%v: no %q in\n%s", err, words, text)
		}
	}
	// A second host's block, beside the first in one ssh config: its own prefix.
	out, err = exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "ssh-config", "-alias", "nas-", "nas").Output()
	text = string(out)
	for _, words := range []string{"Host nas-*\n", "ProxyCommand ssh nas " + bin + " -dir " + h.dir + " mcp -policy " + h.policy + " connect -alias nas- %n\n"} {
		if err != nil || !strings.Contains(text, words) {
			t.Fatalf("%v: no %q in\n%s", err, words, text)
		}
	}
	if out, err := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "ssh-config", "-alias", "kk-nas-", "nas").Output(); err == nil || !strings.Contains(string(out), "a prefix is") {
		t.Fatalf("a prefix whose names kk-* would take: %v %s", err, out)
	}
	if out, err := exec.Command(bin, "-dir", h.dir, "mcp", "-policy", h.policy, "ssh-config", "nas;rm").Output(); err == nil || !strings.Contains(string(out), "DEST is") {
		t.Fatalf("a destination a shell would read as two: %v %s", err, out)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *lockedBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }
