// Package test runs the whole system end to end through the real kekkai command with the
// local driver: the real application, journal, lock, supervisors, guest protocol and guest
// agent, with processes standing in for VMs.
package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/habituallyidle/kekkai/internal/adapters/guestrpc"
	"github.com/habituallyidle/kekkai/internal/core"
)

var bin, guestBin, sshdBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "kekkai-bin")
	if err != nil {
		panic(err)
	}
	bin, guestBin, sshdBin = filepath.Join(dir, "kekkai"), filepath.Join(dir, "kekkai-guest"), filepath.Join(dir, "sshd")
	for path, pkg := range map[string]string{bin: "../cmd/kekkai", guestBin: "../cmd/kekkai-guest", sshdBin: "./sshd"} {
		if out, err := exec.Command("go", "build", "-o", path, pkg).CombinedOutput(); err != nil {
			panic(string(out))
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type answer map[string]any

// host is one data directory.
type host struct {
	t   *testing.T
	dir string
}

// run runs one kekkai command and returns what it printed and its error code ("" on success).
func (h host) run(stdin string, args ...string) (answer, string) {
	h.t.Helper()
	cmd := exec.Command(bin, append([]string{"-dir", h.dir}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var one answer
	if json.Unmarshal(out, &one) != nil {
		one = answer{"raw": string(out)}
	}
	if err != nil {
		code, _ := one["code"].(string)
		if code == "" {
			h.t.Fatalf("kekkai %v: %v\n%s%s", args, err, out, stderr.String())
		}
		return one, code
	}
	return one, ""
}

func (h host) ok(args ...string) answer {
	h.t.Helper()
	out, code := h.run("", args...)
	if code != "" {
		h.t.Fatalf("kekkai %v: %v", args, out)
	}
	return out
}

func (h host) code(args ...string) string {
	h.t.Helper()
	_, code := h.run("", args...)
	return code
}

// phase is the sandbox's phase, or "absent".
func (h host) phase(id string) string {
	h.t.Helper()
	out, code := h.run("", "get", id)
	if code == "not_found" {
		return "absent"
	}
	phase, _ := out["phase"].(string)
	return phase
}

func (h host) sh(id, script string) answer {
	h.t.Helper()
	return h.ok("exec", id, "--", "sh", "-c", script)
}

func (h host) agentLog() string {
	h.t.Helper()
	text, _ := h.ok("log", "agent")["text"].(string)
	return text
}

// sandbox talks to a running sandbox's own socket.
func (h host) sandbox(id, method, path string, body []byte) (int, string) {
	h.t.Helper()
	socket := filepath.Join(h.dir, "sandboxes", id, "ctl.sock")
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	req, _ := http.NewRequest(method, "http://sandbox"+path, bytes.NewReader(body))
	resp, err := client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func (h host) list() []any {
	h.t.Helper()
	out, _ := h.run("", "list")
	var all []any
	_ = json.Unmarshal([]byte(out["raw"].(string)), &all)
	return all
}

func newHost(t *testing.T, options ...string) host {
	t.Helper()
	// Unix socket paths are short; the default temp directory on macOS is not.
	dir, err := os.MkdirTemp("/tmp", "kk")
	if err != nil {
		t.Fatal(err)
	}
	h := host{t, dir}
	h.ok(append([]string{"init", "-driver", "local", "-guest", guestBin, "-memory-mib", "512", "-max-sandbox-mib", "512", "-max-sandbox-vcpus", "2", "-slots", "8"}, options...)...)
	t.Cleanup(func() {
		for _, item := range h.list() {
			// Stopped first: the local driver's halt ends the agent, and its programs only when
			// the agent ends them, as a stop has it do.
			h.code("stop", item.(map[string]any)["id"].(string))
			h.code("destroy", item.(map[string]any)["id"].(string))
		}
		_ = os.RemoveAll(dir)
	})
	return h
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func pid(t *testing.T, h host, id, file string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, "sandboxes", id, file))
	var mark struct{ PID int }
	if err != nil || json.Unmarshal(data, &mark) != nil || mark.PID == 0 {
		t.Fatalf("%s: %v %s", file, err, data)
	}
	return mark.PID
}

const small = `{"image":"base","memMiB":128}`

func TestLifecycleExecAndFiles(t *testing.T) {
	h := newHost(t)
	if code := h.code("list"); code != "" {
		t.Fatal(code)
	}
	if made := h.ok("create", "one", small); made["phase"] != "stopped" || made["vcpus"] != 1.0 || made["lifetime"] != "persistent" {
		t.Fatalf("create: %v", made)
	}
	h.ok("create", "one", small) // the same request again is the same sandbox
	if out, code := h.run(`{"image":"base","memMiB":256}`, "create", "one"); code != "conflict" {
		t.Fatalf("a different spec for the same ID: %v", out)
	}
	for args, want := range map[string]string{
		"get nope": "not_found", "start nope": "not_found", "exec one -- true": "not_running",
		"create Bad_Name " + small: "invalid", `create big {"image":"base","memMiB":4096}`: "invalid", `create x {"image":"base","oops":1}`: "invalid",
	} {
		if code := h.code(strings.Split(args, " ")...); code != want {
			t.Errorf("%s: %q, want %q", args, code, want)
		}
	}
	if started := h.ok("start", "one"); started["phase"] != "running" {
		t.Fatalf("start: %v", started)
	}
	h.ok("start", "one") // starting a running sandbox changes nothing
	first := pid(t, h, "one", "vm.json")
	if out := h.sh("one", "echo out; echo err >&2; exit 3"); out["exitCode"] != 3.0 || out["stdout"] != "out\n" || out["stderr"] != "err\n" {
		t.Fatalf("exec: %v", out)
	}
	// As the sandbox's root instead of its unprivileged user: the host's own hand, as a workload's is.
	if out := h.ok("exec", "one", "--root", "--", "sh", "-c", "id -u"); out["exitCode"] != 0.0 || out["stdout"] == "" {
		t.Fatalf("exec as root: %v", out)
	}
	// The sandbox's own socket: exec with a body, and files.
	if status, body := h.sandbox("one", "POST", "/exec", []byte(`{"argv":["sh","-c","cat; echo $GREETING"],"stdin":"in ","env":{"GREETING":"hi"}}`)); status != 200 || !strings.Contains(body, `"stdout":"in hi\n"`) {
		t.Fatalf("exec over the socket: %d %s", status, body)
	}
	if status, body := h.sandbox("one", "POST", "/exec", []byte(`{"argv":["sleep","30"],"timeoutSeconds":1}`)); status != 200 || !strings.Contains(body, `"timedOut":true`) {
		t.Fatalf("exec past its time limit: %d %s", status, body)
	}
	if status, body := h.sandbox("one", "PUT", "/files?path=/notes/a.bin&mode=600", []byte{0, 255, 10}); status != 200 {
		t.Fatalf("write: %d %s", status, body)
	}
	if status, body := h.sandbox("one", "GET", "/files?path=/notes/a.bin", nil); status != 200 || body != "\x00\xff\n" {
		t.Fatalf("read: %d %q", status, body)
	}
	if status, body := h.sandbox("one", "GET", "/files?path=/missing", nil); status != 404 || !strings.Contains(body, "not_found") {
		t.Fatalf("read of a missing file: %d %s", status, body)
	}
	if status, body := h.sandbox("one", "GET", "/files?path=../../etc/passwd", nil); status == 200 {
		t.Fatalf("read outside the sandbox: %s", body)
	}

	began := time.Now()
	h.ok("stop", "one")
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("stop took %v: the VM did not die when told", took)
	}
	if status, body := h.sandbox("one", "GET", "/health", nil); status != 0 {
		t.Fatalf("the sandbox's socket answers after stop returned: %d %s", status, body)
	}
	if h.phase("one") != "stopped" || h.code("exec", "one", "--", "true") != "not_running" {
		t.Fatal("after stop")
	}
	if syscall.Kill(first, 0) == nil {
		t.Fatal("the VM outlived stop")
	}
	h.ok("stop", "one")
	// The disk outlives the VM.
	h.ok("start", "one")
	if status, body := h.sandbox("one", "GET", "/files?path=/notes/a.bin", nil); status != 200 || body != "\x00\xff\n" {
		t.Fatalf("the disk across runs: %d %q", status, body)
	}
	h.ok("destroy", "one")
	if h.phase("one") != "absent" || len(h.list()) != 0 {
		t.Fatal("after destroy")
	}
	if _, err := os.Stat(filepath.Join(h.dir, "sandboxes", "one")); !os.IsNotExist(err) {
		t.Fatalf("destroy left files: %v", err)
	}
	h.ok("destroy", "one")
}

// Nothing watches from above: a sandbox's supervisor notices its VM died and records it, and
// nothing restarts a sandbox that died.
func TestDeadSandboxesAreNoticedAndNotRestarted(t *testing.T) {
	h := newHost(t)
	h.ok("create", "a", small)
	h.ok("start", "a")
	vm, supervisor := pid(t, h, "a", "vm.json"), pid(t, h, "a", "supervisor.json")
	_ = syscall.Kill(vm, syscall.SIGKILL)
	waitFor(t, "the death to be recorded", func() bool { return h.phase("a") == "stopped" })
	waitFor(t, "the supervisor to end with its VM", func() bool { return syscall.Kill(supervisor, 0) != nil })
	time.Sleep(300 * time.Millisecond)
	h.ok("tick")
	if h.phase("a") != "stopped" {
		t.Fatal("a dead sandbox was restarted")
	}
	// A supervisor that died is given back by the next command that changes anything.
	h.ok("start", "a")
	_ = syscall.Kill(pid(t, h, "a", "supervisor.json"), syscall.SIGKILL)
	waitFor(t, "the socket to go quiet", func() bool { status, _ := h.sandbox("a", "GET", "/health", nil); return status == 0 })
	h.ok("tick")
	if status, body := h.sandbox("a", "GET", "/health", nil); status != 200 {
		t.Fatalf("the supervisor was not given back: %d %s", status, body)
	}
	if h.phase("a") != "running" || pid(t, h, "a", "vm.json") == vm {
		t.Fatal("the sandbox should still be the second VM")
	}
}

// After a reboot the journal wants VMs that are gone and no supervisor is left to say so. The
// next command sees it, and their memory is not held against anyone.
func TestCommandsCatchUpAfterEverythingDied(t *testing.T) {
	h := newHost(t)
	h.ok("create", "a", `{"image":"base","memMiB":512}`)
	h.ok("create", "b", `{"image":"base","memMiB":512}`)
	h.ok("start", "a")
	_ = syscall.Kill(pid(t, h, "a", "supervisor.json"), syscall.SIGKILL)
	_ = syscall.Kill(pid(t, h, "a", "vm.json"), syscall.SIGKILL)
	time.Sleep(200 * time.Millisecond)
	if phase := h.phase("a"); phase == "running" {
		t.Fatalf("a dead sandbox reads as %s", phase)
	}
	h.ok("start", "b")
	if h.phase("a") != "stopped" {
		t.Fatalf("a: %s", h.phase("a"))
	}
	h.ok("stop", "b")
	h.ok("start", "a")
}

func TestDisposable(t *testing.T) {
	h := newHost(t)
	// Its time is kept by its own supervisor.
	h.ok("create", "brief", `{"image":"base","memMiB":128,"lifetime":"disposable","ttlSeconds":2}`)
	h.ok("start", "brief")
	vm := pid(t, h, "brief", "vm.json")
	waitFor(t, "the sandbox to expire", func() bool { return h.phase("brief") == "absent" })
	if syscall.Kill(vm, 0) == nil {
		t.Fatal("its VM outlived it")
	}
	// Stopped means over.
	h.ok("create", "once", `{"image":"base","memMiB":128,"lifetime":"disposable","ttlSeconds":600}`)
	h.ok("start", "once")
	h.ok("stop", "once")
	if h.phase("once") != "absent" {
		t.Fatal("a stopped disposable sandbox remained")
	}
	// One never started still expires, on the next command that changes anything.
	h.ok("create", "idle", `{"image":"base","memMiB":128,"lifetime":"disposable","ttlSeconds":1}`)
	time.Sleep(2100 * time.Millisecond)
	h.ok("tick")
	if h.phase("idle") != "absent" {
		t.Fatal("an unstarted disposable sandbox did not expire")
	}
}

func TestBudgetAndSleep(t *testing.T) {
	h := newHost(t)
	half := `{"image":"base","memMiB":256}`
	for _, id := range []string{"a", "b", "c"} {
		h.ok("create", id, half)
	}
	h.ok("start", "a")
	h.ok("start", "b")
	if code := h.code("start", "c"); code != "no_memory" {
		t.Fatalf("a third sandbox on a budget for two: %q", code)
	}
	// The local driver cannot save memory, so sleeping is stopping: the caller's code is the
	// same on every host.
	h.ok("sleep", "a")
	if status, body := h.sandbox("a", "GET", "/health", nil); status != 0 {
		t.Fatalf("the sandbox's socket answers after sleep returned: %d %s", status, body)
	}
	if h.phase("a") != "stopped" {
		t.Fatalf("after sleep: %s", h.phase("a"))
	}
	h.ok("start", "c")
	h.ok("stop", "b")
	h.ok("start", "a")
}

// Commands are separate processes; the lock makes them take turns.
func TestCommandsAtOnce(t *testing.T) {
	h := newHost(t)
	var group sync.WaitGroup
	failures := make(chan string, 16)
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func(id string) {
			defer group.Done()
			for _, args := range [][]string{{"create", id, `{"image":"base","memMiB":64}`}, {"start", id}, {"exec", id, "--", "true"}, {"stop", id}, {"start", id}} {
				if out, err := exec.Command(bin, append([]string{"-dir", h.dir}, args...)...).CombinedOutput(); err != nil {
					failures <- fmt.Sprintf("%v: %s", args, out)
					return
				}
			}
		}("s" + strconv.Itoa(i))
	}
	group.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
	running := 0
	for _, item := range h.list() {
		if item.(map[string]any)["phase"] == "running" {
			running++
		}
	}
	if running != 8 {
		t.Fatalf("%d of 8 running", running)
	}
}

func agent(script, extra string) string {
	load, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", script}, "env": map[string]string{"ROLE": "worker"}})
	return `{"image":"base","memMiB":128,"workload":` + string(load) + extra + `}`
}

// A sandbox boots into its workload: no call tells it what to run, its output is the
// sandbox's log, and the sandbox ends when it does, without anyone asking.
func TestWorkload(t *testing.T) {
	h := newHost(t)
	made := h.ok("create", "agent", agent(`echo "agent up as $ROLE"; echo progress > note.txt; sleep 2; echo "agent done"; exit 3`, ""))
	if fmt.Sprint(made["workload"]) != fmt.Sprint([]string{"sh", "-c", `echo "agent up as $ROLE"; echo progress > note.txt; sleep 2; echo "agent done"; exit 3`}) || strings.Contains(fmt.Sprint(made), "worker") {
		t.Fatalf("the view shows the argv and never the environment: %v", made)
	}
	h.ok("start", "agent")
	waitFor(t, "the workload's first line", func() bool { return strings.Contains(h.agentLog(), "agent up as worker") })
	waitFor(t, "the sandbox to stop after its workload exits", func() bool { return h.phase("agent") == "stopped" })
	log := h.agentLog()
	if !strings.Contains(log, "agent done") || !strings.Contains(log, "kekkai: workload exited: code 3") {
		t.Fatalf("log after exit: %q", log)
	}
	if rest := h.ok("log", "agent", strconv.Itoa(len(log))); rest["text"] != "" || rest["next"] != float64(len(log)) {
		t.Fatalf("reading from the end: %v", rest)
	}
	// Starting it runs the workload again, on the same disk, with a fresh log.
	h.ok("start", "agent")
	waitFor(t, "the second run", func() bool { return strings.Contains(h.agentLog(), "agent up") })
	if strings.Contains(h.agentLog(), "agent done") {
		t.Fatal("the log of the earlier boot was kept")
	}
	if status, body := h.sandbox("agent", "GET", "/files?path=/note.txt", nil); status != 200 || body != "progress\n" {
		t.Fatalf("the disk across runs: %d %q", status, body)
	}
	h.ok("stop", "agent")

	// An ephemeral agent: runs to completion and is gone.
	h.ok("create", "once", agent("sleep 1; echo finished", `,"lifetime":"disposable","ttlSeconds":600`))
	h.ok("start", "once")
	waitFor(t, "the ephemeral sandbox to disappear", func() bool { return h.phase("once") == "absent" })

	// A workload that cannot start is a sandbox that did not start.
	h.ok("create", "broken", `{"image":"base","memMiB":128,"workload":{"argv":["/no/such/agent"]}}`)
	if code := h.code("start", "broken"); code != "did_not_start" {
		t.Fatalf("start with a missing program: %q", code)
	}
	if code := h.code("log", "nope"); code != "not_found" {
		t.Fatalf("log of an unknown sandbox: %q", code)
	}
}

// Events reach an agent as requests to a port it listens on.
func TestPortForward(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3 as the program that listens")
	}
	h := newHost(t)
	// With the local driver the sandbox shares the host's ports: take a free one.
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	load, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", fmt.Sprintf("mkdir -p www; printf 'from inside' > www/hello.txt; sleep 1; cd www && exec python3 -m http.server %d --bind 127.0.0.1", port)}})
	h.ok("create", "web", `{"image":"base","memMiB":128,"workload":`+string(load)+`}`)
	h.ok("start", "web")
	get := func(path string) (int, string) {
		return h.sandbox("web", "GET", fmt.Sprintf("/ports/%d/%s", port, path), nil)
	}
	if status, body := get("hello.txt"); status != 502 || !strings.Contains(body, `"port_closed"`) {
		t.Fatalf("before anything listens: %d %s", status, body)
	}
	status, body := 0, ""
	for i := 0; i < 100 && status != 200; i++ {
		time.Sleep(50 * time.Millisecond)
		status, body = get("hello.txt")
	}
	if status != 200 || body != "from inside" {
		t.Fatalf("through the forward: %d %q", status, body)
	}
	if status, _ := get("missing"); status != 404 {
		t.Fatalf("the program's own 404 should pass through: %d", status)
	}
	h.ok("stop", "web")
	if status, body := get("hello.txt"); status != 0 {
		t.Fatalf("the sandbox's socket answers after stop returned: %d %s", status, body)
	}
}

// connect is a pipe to a port inside: what is written goes in, what the program answers comes
// out, byte for byte, until the program closes the connection.
func TestConnect(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3 as the program that listens")
	}
	h := newHost(t)
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	port := strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
	_ = probe.Close()
	// It starts listening a second after the sandbox does, greets, answers one line and hangs up.
	server := `import socket,time
time.sleep(1)
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", ` + port + `)); s.listen()
while True:
    c, _ = s.accept(); c.sendall(b"\x00hello\xff\n"); f = c.makefile("rb"); c.sendall(b"got " + f.readline()); f.close(); c.close()`
	load, _ := json.Marshal(map[string]any{"argv": []string{"python3", "-c", server}})
	h.ok("create", "pipe", `{"image":"base","memMiB":128,"workload":`+string(load)+`}`)
	connect := func(input string, args ...string) (string, string, error) {
		cmd := exec.Command(bin, append([]string{"-dir", h.dir, "connect", "pipe"}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		return string(out), stderr.String(), err
	}
	// Nothing goes to the output but the connection, not even why there is none.
	if out, stderr, err := connect("", port); err == nil || out != "" || !strings.Contains(stderr, "not_running") {
		t.Fatalf("a sandbox that does not run: %v %q %q", err, out, stderr)
	}
	h.ok("start", "pipe")
	if out, stderr, err := connect("", port); err == nil || out != "" || !strings.Contains(stderr, "port_closed") {
		t.Fatalf("before anything listens, without -wait: %v %q %q", err, out, stderr)
	}
	if out, stderr, err := connect("line one\n", "-wait", "10s", port); err != nil || out != "\x00hello\xff\ngot line one\n" {
		t.Fatalf("through the connection: %v %q %q", err, out, stderr)
	}
	if _, stderr, err := connect("", "70000"); err == nil || !strings.Contains(stderr, "invalid") {
		t.Fatalf("a port that cannot be: %v %q", err, stderr)
	}
}

func TestServicesAreTheOperatorsToOffer(t *testing.T) {
	h := newHost(t, "-service", "api.internal=127.0.0.1:3000")
	if made := h.ok("create", "w", `{"image":"base","memMiB":128,"services":["api.internal"]}`); fmt.Sprint(made["services"]) != "[api.internal]" {
		t.Fatalf("%v", made)
	}
	if code := h.code("create", "x", `{"image":"base","services":["vault.internal"]}`); code != "invalid" {
		t.Fatalf("a service the host does not offer: %q", code)
	}
}

// Shares are the operator's to offer, and only a host with VMs can offer them.
func TestSharesAreTheOperatorsToOffer(t *testing.T) {
	h := newHost(t)
	if code := h.code("create", "x", `{"image":"base","shares":["slop:rw"]}`); code != "invalid" {
		t.Fatalf("a share the host does not offer: %q", code)
	}
	if code := h.code("init", "-driver", "local", "-guest", guestBin, "-share", "slop="+t.TempDir()); code != "invalid" {
		t.Fatalf("a share on the local driver: %q", code)
	}
}

// A volume outlives the sandbox that wrote it, and one sandbox at a time has it.
func TestVolume(t *testing.T) {
	h := newHost(t)
	run := func(id, script string) string {
		load, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", script}})
		h.ok("create", id, `{"image":"base","memMiB":64,"volume":"notes","volumeMiB":32,"workload":`+string(load)+`}`)
		return id
	}
	h.ok("start", run("first", "echo kept > data/note; sleep 30"))
	waitFor(t, "the note", func() bool {
		return strings.Contains(fmt.Sprint(h.sh("first", "cat data/note 2>&1")["stdout"]), "kept")
	})
	run("second", "cat data/note; sleep 30")
	if code := h.code("start", "second"); code != "volume_in_use" {
		t.Fatalf("a second sandbox on a volume in use: %q", code)
	}
	h.ok("destroy", "first")
	h.ok("start", "second")
	waitFor(t, "the second sandbox to read what the first left", func() bool { return strings.Contains(h.ok("log", "second")["text"].(string), "kept") })
}

// A volume can be copied out while its sandbox runs, and put back only while nothing has it.
func TestVolumeExportAndImport(t *testing.T) {
	h := newHost(t)
	load, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", "echo first > data/note; sleep 30"}})
	h.ok("create", "writer", `{"image":"base","memMiB":64,"volume":"notes","volumeMiB":32,"workload":`+string(load)+`}`)
	if view := h.ok("start", "writer"); view["pid"] == nil {
		t.Fatalf("a running sandbox shows its process: %v", view)
	}
	waitFor(t, "the note", func() bool {
		return strings.Contains(fmt.Sprint(h.sh("writer", "cat data/note 2>&1")["stdout"]), "first")
	})
	copied := filepath.Join(t.TempDir(), "notes.copy")
	h.ok("volume", "export", "notes", copied)
	h.sh("writer", "echo second > data/note")
	if code := h.code("volume", "import", "notes", copied); code != "volume_in_use" {
		t.Fatalf("import over a volume a sandbox runs on: %q", code)
	}
	if code := h.code("volume", "export", "notes", filepath.Dir(copied)); code != "invalid" {
		t.Fatalf("export over something that exists: %q", code)
	}
	if code := h.code("volume", "export", "absent", copied+"2"); code != "not_found" {
		t.Fatalf("export of a volume that does not exist: %q", code)
	}
	h.ok("stop", "writer")
	if view := h.ok("get", "writer"); view["pid"] != nil {
		t.Fatalf("a stopped sandbox shows a process: %v", view)
	}
	h.ok("volume", "import", "notes", copied)
	if code := h.code("volume", "import", "notes", copied+".absent"); code != "invalid" {
		t.Fatalf("import of a file that is not there: %q", code)
	}
	reader, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", "cat data/note; sleep 30"}})
	h.ok("create", "reader", `{"image":"base","memMiB":64,"volume":"notes","volumeMiB":32,"workload":`+string(reader)+`}`)
	h.ok("start", "reader")
	waitFor(t, "the reader to find the copy, not what was written after it", func() bool {
		log := h.ok("log", "reader")["text"].(string)
		return strings.Contains(log, "first") && !strings.Contains(log, "second")
	})
	if code := h.code("volume", "remove", "notes"); code != "volume_in_use" {
		t.Fatalf("remove of a volume a sandbox runs on: %q", code)
	}
	h.ok("destroy", "reader")
	h.ok("volume", "remove", "notes")
	h.ok("volume", "remove", "notes") // gone already: still done
	if code := h.code("volume", "export", "notes", copied+"3"); code != "not_found" {
		t.Fatalf("export of a removed volume: %q", code)
	}
}

// Stop tells the workload first, so an agent can let go of what it holds.
func TestStopLetsTheWorkloadFinish(t *testing.T) {
	h := newHost(t)
	h.ok("create", "agent", agent(`trap 'echo released; exit 0' TERM; echo holding; while true; do sleep 0.1; done`, ""))
	h.ok("start", "agent")
	waitFor(t, "the workload", func() bool { return strings.Contains(h.agentLog(), "holding") })
	began := time.Now()
	h.ok("stop", "agent")
	if log := h.agentLog(); !strings.Contains(log, "released") || time.Since(began) > 5*time.Second {
		t.Fatalf("stop took %v, log %q", time.Since(began), log)
	}
}

// What a sandbox's spec says every program starts with reaches the workload, each exec and each
// terminal; what one of them names itself wins; and nobody is shown it again.
func TestEnv(t *testing.T) {
	h := newHost(t)
	load, _ := json.Marshal(map[string]any{"argv": []string{"sh", "-c", `echo "workload has $KEY as $ROLE"; sleep 30`}, "env": map[string]string{"ROLE": "worker"}})
	spec := `{"image":"base","memMiB":128,"env":{"KEY":"s3cret","ROLE":"anyone"},"workload":` + string(load) + `}`
	// A value this command has in its own environment is taken from there by name.
	create := exec.Command(bin, "-dir", h.dir, "create", "agent", "-env", "FROM_HOST", spec)
	create.Env = append(os.Environ(), "FROM_HOST=the host's")
	made, err := create.Output()
	if err != nil || strings.Contains(string(made), "s3cret") || strings.Contains(string(made), "the host's") {
		t.Fatalf("create shows no environment: %v %s", err, made)
	}
	if code := h.code("create", "other", "-env", "KEKKAI_TEST_NOT_SET", small); code != "invalid" {
		t.Fatalf("-env of a variable this command does not have: %q", code)
	}
	if code := h.code("create", "other", small, "-env", "PATH"); code != "invalid" || h.phase("other") != "absent" {
		t.Fatalf("-env after the spec, where it would be passed over: %q", code)
	}
	if code := h.code("create", "other", `{"image":"base","env":{"A=B":"x"}}`); code != "invalid" {
		t.Fatalf("a name no variable can have: %q", code)
	}
	h.ok("start", "agent")
	waitFor(t, "the workload to say what it has", func() bool { return strings.Contains(h.agentLog(), "workload has s3cret as worker") })
	if out := h.sh("agent", `echo "$KEY/$ROLE/$FROM_HOST"`); out["stdout"] != "s3cret/anyone/the host's\n" {
		t.Fatalf("exec: %v", out)
	}
	if status, body := h.sandbox("agent", "POST", "/exec", []byte(`{"argv":["sh","-c","echo $KEY"],"env":{"KEY":"mine"}}`)); status != 200 || !strings.Contains(body, `"stdout":"mine\n"`) {
		t.Fatalf("what a call names itself wins: %d %s", status, body)
	}
	if shown := fmt.Sprint(h.ok("get", "agent"), h.list()); strings.Contains(shown, "s3cret") || strings.Contains(shown, "the host's") {
		t.Fatalf("get and list show no environment: %s", shown)
	}
	// It is the sandbox's for every boot.
	h.ok("stop", "agent")
	h.ok("start", "agent")
	if out := h.sh("agent", `echo "$KEY"`); out["stdout"] != "s3cret\n" {
		t.Fatalf("after another start: %v", out)
	}
}

// A program can be given a terminal of its own in a sandbox: it sees one, of the size asked
// for, with the sandbox's environment; the command ends with the program's exit code; and
// hanging up on the command hangs up on the program.
func TestShell(t *testing.T) {
	h := newHost(t)
	h.ok("create", "one", `{"image":"base","memMiB":128,"env":{"KEY":"s3cret"}}`)
	if code := h.code("shell", "one"); code != "not_running" {
		t.Fatalf("a terminal in a sandbox that does not run: %q", code)
	}
	h.ok("start", "one")
	shell := func(script string) *exec.Cmd {
		return exec.Command(bin, "-dir", h.dir, "shell", "one", "--", "sh", "-c", script)
	}
	out, err := shell(`test -t 0 && test -t 1 && echo "a terminal, $TERM, with $KEY"; stty size; exit 5`).Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 5 {
		t.Fatalf("the program's exit code is the command's: %v %q", err, out)
	}
	// A terminal ends its lines its own way, and one nobody sized is 24 by 80.
	if text := strings.ReplaceAll(string(out), "\r\n", "\n"); text != "a terminal, xterm-256color, with s3cret\n24 80\n" {
		t.Fatalf("what the program printed: %q", text)
	}
	// What is typed reaches the program.
	typing := shell(`read line; echo "got $line"`)
	typing.Stdin = strings.NewReader("hello\n")
	if out, err := typing.Output(); err != nil || !strings.Contains(string(out), "got hello") {
		t.Fatalf("typing: %v %q", err, out)
	}
	// All of what a program printed arrives, its last line too, and how it ended.
	if out, err := shell(`seq 1 200000; kill -TERM $$`).Output(); !errors.As(err, &exit) || exit.ExitCode() != 128+15 || !strings.HasSuffix(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n199999\n200000\n") {
		t.Fatalf("a long output and a death by signal: %v, %d bytes ending %q", err, len(out), out[max(0, len(out)-30):])
	}
	// The window's size follows the one who looks.
	conn := func(ctx context.Context, _ core.ID) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(h.dir, "sandboxes", "one", "guest.sock"))
	}
	terminal, err := guestrpc.New(conn).Terminal(context.Background(), "one", core.TerminalRequest{Argv: []string{"sh", "-c", "read go; stty size"}, Rows: 30, Cols: 100})
	if err != nil || terminal.Resize(50, 200) != nil {
		t.Fatal(err)
	}
	_, _ = terminal.Write([]byte("go\n"))
	if sized, err := io.ReadAll(terminal); err != nil || !strings.Contains(string(sized), "50 200") || terminal.Exit != 0 {
		t.Fatalf("after a resize: %v %q, exit %d", err, sized, terminal.Exit)
	}
	// What a program leaves printing, deaf to the hang-up, does not keep its terminal open after it.
	began := time.Now()
	if out, err := shell(`(trap "" HUP; end=$(($(date +%s) + 6)); while [ $(date +%s) -lt $end ]; do echo more; done) & sleep 0.3; echo "the program is over"`).Output(); err != nil || !strings.Contains(string(out), "the program is over") || time.Since(began) > 3*time.Second {
		t.Fatalf("a program that left something printing: %v after %v", err, time.Since(began))
	}
	if code := h.code("shell", "one", "--", "/no/such/program"); code != "invalid" {
		t.Fatalf("a program that is not there: %q", code)
	}
	// Hanging up: the program is told, and is gone. What it left in a session of its own stays.
	left := `import os,time
if os.fork() == 0:
    os.setsid()
    open("left.pid", "w").write(str(os.getpid()))
    time.sleep(300)`
	held := shell(`python3 -c '` + left + `'; echo $$ > shell.pid; trap 'echo hung up > hup.txt; exit 0' HUP; while true; do sleep 0.1; done`)
	if err := held.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the program in the terminal", func() bool { return h.sh("one", "test -s shell.pid")["exitCode"] == 0.0 })
	_ = held.Process.Kill()
	_ = held.Wait()
	waitFor(t, "the program to hear that its terminal is gone", func() bool { return h.sh("one", "test -s hup.txt")["exitCode"] == 0.0 })
	if out := h.sh("one", "kill -0 $(cat shell.pid) 2>&1"); out["exitCode"] == 0.0 {
		t.Fatalf("the program outlived its terminal: %v", out)
	}
	if out := h.sh("one", "kill $(cat left.pid) 2>&1"); out["exitCode"] != 0.0 {
		t.Fatalf("what the program left in a session of its own went with the terminal: %v", out)
	}
}

// The agent runs nothing until the sandbox's environment has been given, which a start does
// before it answers: a caller that asks early is told the sandbox is not running yet, and no
// program starts without what the sandbox was to give it.
func TestNothingRunsBeforeTheEnvironment(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "kk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "guest.sock")
	agent := exec.Command(guestBin, "-listen", "unix:"+socket, "-root", dir)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Process.Kill(); _ = agent.Wait() })
	guests := guestrpc.New(func(ctx context.Context, _ core.ID) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	})
	ctx := context.Background()
	if err := guests.Ready(ctx, "x"); err != nil {
		t.Fatal(err)
	}
	echo := core.ExecRequest{Argv: []string{"sh", "-c", "echo $KEY"}, TimeoutSeconds: 5}
	if _, err := guests.Exec(ctx, "x", echo); !errors.Is(err, core.ErrNotReady) {
		t.Fatalf("exec before the environment: %v", err)
	}
	if _, err := guests.Terminal(ctx, "x", core.TerminalRequest{Argv: []string{"true"}}); !errors.Is(err, core.ErrNotReady) {
		t.Fatalf("a terminal before the environment: %v", err)
	}
	if err := guests.StartWorkload(ctx, "x", `{"argv":["true"]}`); err == nil {
		t.Fatal("a workload before the environment")
	}
	if err := guests.SetEnv(ctx, "x", `{"KEY":"given"}`); err != nil {
		t.Fatal(err)
	}
	if out, err := guests.Exec(ctx, "x", echo); err != nil || out.Stdout != "given\n" {
		t.Fatalf("exec after: %v %+v", err, out)
	}
	if err := guests.SetEnv(ctx, "x", `{"KEY":"changed"}`); err == nil {
		t.Fatal("the environment was given twice")
	}
}
