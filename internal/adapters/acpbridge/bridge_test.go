package acpbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipeConn is one end of a connection made of two pipes.
type pipeConn struct {
	io.Reader
	io.WriteCloser
	closeRead func() error
}

func (c pipeConn) Close() error { _ = c.closeRead(); return c.WriteCloser.Close() }

func connPair() (pipeConn, pipeConn) {
	ar, bw := io.Pipe()
	br, aw := io.Pipe()
	return pipeConn{ar, aw, ar.Close}, pipeConn{br, bw, br.Close}
}

// fakeAgent is an ACP agent that answers as a real one would, and keeps what it was sent.
type fakeAgent struct {
	cwd     string
	mu      sync.Mutex
	got     []map[string]any
	session string
}

func (f *fakeAgent) seen() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any{}, f.got...)
}

func (f *fakeAgent) run(conn pipeConn) {
	enc := json.NewEncoder(conn)
	lines := bufio.NewScanner(conn)
	var prompt any // the prompt waiting for its permission
	for lines.Scan() {
		var m map[string]any
		_ = json.Unmarshal(lines.Bytes(), &m)
		f.mu.Lock()
		f.got = append(f.got, m)
		f.mu.Unlock()
		params, _ := m["params"].(map[string]any)
		switch m["method"] {
		case "initialize":
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": map[string]any{"protocolVersion": 1}})
		case "session/new":
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": map[string]any{"sessionId": f.session, "models": "theirs"}})
		case "session/prompt":
			prompt = m["id"]
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "session/update", "params": map[string]any{"sessionId": params["sessionId"], "update": "working in " + f.cwd}})
			// Every agent numbers its requests from 1: the client must still tell them apart.
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "session/request_permission", "params": map[string]any{"sessionId": params["sessionId"]}})
		case nil: // the answer to its permission request
			if m["id"] == float64(1) {
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": prompt, "result": map[string]any{"stopReason": "end_turn", "allowed": m["result"]}})
			}
		}
	}
}

// client is the test's side of a bridge: it sends lines and reads them back.
type client struct {
	t     *testing.T
	in    *io.PipeWriter
	lines chan map[string]any
}

func newBridge(t *testing.T, open Open) *client {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() { _ = New(open, "test").Serve(context.Background(), inR, outW); _ = outW.Close() }()
	c := &client{t: t, in: inW, lines: make(chan map[string]any, 64)}
	go func() {
		lines := bufio.NewScanner(outR)
		for lines.Scan() {
			var m map[string]any
			_ = json.Unmarshal(lines.Bytes(), &m)
			c.lines <- m
		}
		close(c.lines)
	}()
	t.Cleanup(func() { _ = inW.Close() })
	return c
}

func (c *client) send(m map[string]any) {
	c.t.Helper()
	m["jsonrpc"] = "2.0"
	line, _ := json.Marshal(m)
	if _, err := c.in.Write(append(line, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) read() map[string]any {
	c.t.Helper()
	select {
	case m := <-c.lines:
		return m
	case <-time.After(5 * time.Second):
		c.t.Fatal("no message from the bridge")
		return nil
	}
}

// sandboxes is an Open whose every folder gets a fake agent of its own.
func sandboxes(agents map[string]*fakeAgent) Open {
	return func(_ context.Context, cwd string) (io.ReadWriteCloser, string, error) {
		f := agents[cwd]
		if f == nil {
			return nil, "", errors.New("no git remote")
		}
		ours, theirs := connPair()
		go f.run(theirs)
		return ours, f.cwd, nil
	}
}

func TestTheBridgeIsTheAgentTheClientInitializes(t *testing.T) {
	c := newBridge(t, sandboxes(nil))
	c.send(map[string]any{"id": 0, "method": "initialize", "params": map[string]any{"protocolVersion": 2}})
	m := c.read()
	result, _ := m["result"].(map[string]any)
	if m["id"] != float64(0) || result["protocolVersion"] != float64(1) {
		t.Fatalf("initialize: %v", m)
	}
	if info, _ := result["agentInfo"].(map[string]any); info["name"] != "kekkai" {
		t.Fatalf("agentInfo: %v", result)
	}
}

// A session's agent is told the client has no files or terminals, and gets the sandbox's folder
// and only the MCP servers it can reach; its answer, models and all, is the client's.
func TestASessionStartsInItsSandbox(t *testing.T) {
	f := &fakeAgent{cwd: "/work/app", session: "s1"}
	c := newBridge(t, sandboxes(map[string]*fakeAgent{"/Users/me/app": f}))
	c.send(map[string]any{"id": 1, "method": "session/new", "params": map[string]any{
		"cwd": "/Users/me/app", "additionalDirectories": []any{"/Users/me/lib"},
		"mcpServers": []any{
			map[string]any{"type": "http", "name": "web", "url": "https://x"},
			map[string]any{"name": "local", "command": "/Users/me/bin/tool"},
			map[string]any{"type": "acp", "name": "t3-code"},
		},
	}})
	m := c.read()
	result, _ := m["result"].(map[string]any)
	if m["id"] != float64(1) || result["sessionId"] != "s1" || result["models"] != "theirs" {
		t.Fatalf("session/new: %v", m)
	}
	got := f.seen()
	if len(got) != 2 || got[0]["method"] != "initialize" || got[1]["method"] != "session/new" {
		t.Fatalf("the agent was sent %v", got)
	}
	caps := got[0]["params"].(map[string]any)["clientCapabilities"].(map[string]any)
	if caps["terminal"] != false || caps["fs"].(map[string]any)["writeTextFile"] != false {
		t.Fatalf("the agent was offered the client's machine: %v", caps)
	}
	params := got[1]["params"].(map[string]any)
	servers, _ := params["mcpServers"].([]any)
	if params["cwd"] != "/work/app" || params["additionalDirectories"] != nil || len(servers) != 1 {
		t.Fatalf("session/new as the agent got it: %v", params)
	}
}

func TestAFolderThatCannotBeOpenedIsSaid(t *testing.T) {
	c := newBridge(t, sandboxes(nil))
	c.send(map[string]any{"id": 7, "method": "session/new", "params": map[string]any{"cwd": "/tmp/scratch", "mcpServers": []any{}}})
	m := c.read()
	failure, _ := m["error"].(map[string]any)
	if m["id"] != float64(7) || !strings.Contains(failure["message"].(string), "no git remote") {
		t.Fatalf("session/new without a remote: %v", m)
	}
}

// Two sessions in two sandboxes: each prompt reaches its own agent, and the permission requests
// both agents number 1 come back to each, answered as the client answered it.
func TestSessionsAreKeptApart(t *testing.T) {
	a := &fakeAgent{cwd: "/work/a", session: "sa"}
	b := &fakeAgent{cwd: "/work/b", session: "sb"}
	c := newBridge(t, sandboxes(map[string]*fakeAgent{"/x/a": a, "/x/b": b}))
	for i, cwd := range []string{"/x/a", "/x/b"} {
		c.send(map[string]any{"id": 10 + i, "method": "session/new", "params": map[string]any{"cwd": cwd, "mcpServers": []any{}}})
		if m := c.read(); m["result"] == nil {
			t.Fatalf("session/new %s: %v", cwd, m)
		}
	}
	permissions := map[string]any{} // session → the id the client saw
	for i, session := range []string{"sa", "sb"} {
		c.send(map[string]any{"id": 20 + i, "method": "session/prompt", "params": map[string]any{"sessionId": session}})
		update := c.read()
		if p, _ := update["params"].(map[string]any); update["method"] != "session/update" || p["sessionId"] != session {
			t.Fatalf("update for %s: %v", session, update)
		}
		request := c.read()
		if request["method"] != "session/request_permission" {
			t.Fatalf("permission for %s: %v", session, request)
		}
		permissions[session] = request["id"]
	}
	if permissions["sa"] == permissions["sb"] {
		t.Fatalf("two agents' requests reached the client with one id: %v", permissions)
	}
	for _, session := range []string{"sb", "sa"} {
		c.send(map[string]any{"id": permissions[session], "result": "yes for " + session})
	}
	done := map[any]any{}
	for range 2 {
		m := c.read()
		done[m["id"]] = m["result"].(map[string]any)["allowed"]
	}
	if done[float64(20)] != "yes for sa" || done[float64(21)] != "yes for sb" {
		t.Fatalf("prompts ended with %v", done)
	}
}

func TestAPromptForNoSessionFails(t *testing.T) {
	c := newBridge(t, sandboxes(nil))
	c.send(map[string]any{"id": 3, "method": "session/prompt", "params": map[string]any{"sessionId": "gone"}})
	if m := c.read(); m["id"] != float64(3) || m["error"] == nil {
		t.Fatalf("prompt for no session: %v", m)
	}
}

// An agent that ends answers the client's requests it had: none waits forever.
func TestAnAgentThatEndsFailsWhatItHad(t *testing.T) {
	f := &fakeAgent{cwd: "/work/app", session: "s1"}
	var theirs pipeConn
	c := newBridge(t, func(_ context.Context, _ string) (io.ReadWriteCloser, string, error) {
		var ours pipeConn
		ours, theirs = connPair()
		go f.run(theirs)
		return ours, f.cwd, nil
	})
	c.send(map[string]any{"id": 1, "method": "session/new", "params": map[string]any{"cwd": "/a", "mcpServers": []any{}}})
	c.read()
	c.send(map[string]any{"id": 2, "method": "session/cancel_all_unknown", "params": map[string]any{"sessionId": "s1"}})
	for len(f.seen()) < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	_ = theirs.Close()
	if m := c.read(); m["id"] != float64(2) || m["error"] == nil {
		t.Fatalf("a request the agent never answered: %v", m)
	}
}
