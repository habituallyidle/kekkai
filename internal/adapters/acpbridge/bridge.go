// Package acpbridge is an Agent Client Protocol agent made of agents in sandboxes. A client, such
// as T3 Code, talks to it as to one agent; each session it opens gets an agent of its own in the
// sandbox of the session's project, and every message of that session goes there and back. The
// client's folders are on its machine and the agents' in their sandboxes: the bridge says each
// session's folder there, and tells the agents the client has no files or terminals to lend, so
// they read, write and run in the sandbox.
package acpbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"
)

// Open readies the sandbox for the client's folder cwd and starts an agent there: its
// connection, and the folder in the sandbox that is cwd's.
type Open func(ctx context.Context, cwd string) (io.ReadWriteCloser, string, error)

// Bridge is one client's connection.
type Bridge struct {
	open    Open
	version string

	out      sync.Mutex // one message at a time to the client
	toClient *json.Encoder

	mu       sync.Mutex
	sessions map[string]*agent         // session id → its agent
	pending  map[string]pendingRequest // an id the bridge gave an agent's request → whose it is
	next     int
}

type pendingRequest struct {
	agent *agent
	id    json.RawMessage
}

// message is one JSON-RPC message, kept whole: what the bridge does not look at passes as sent.
type message map[string]json.RawMessage

func (m message) method() string { var s string; _ = json.Unmarshal(m["method"], &s); return s }

// param is one field of the message's params, "" when it has none.
func (m message) param(key string) string {
	var params map[string]json.RawMessage
	_ = json.Unmarshal(m["params"], &params)
	var s string
	_ = json.Unmarshal(params[key], &s)
	return s
}

const (
	setupTime     = 15 * time.Minute // a sandbox to make, a repository to clone
	errNoMethod   = -32601
	errInternal   = -32603
	errBadRequest = -32602
)

// New is a bridge whose sessions open agents with open; version is the bridge's own, said to
// the client.
func New(open Open, version string) *Bridge {
	return &Bridge{open: open, version: version, sessions: map[string]*agent{}, pending: map[string]pendingRequest{}}
}

// Serve reads the client's messages from in and answers on out until in ends; then every agent
// it started is closed.
func (b *Bridge) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	b.toClient = json.NewEncoder(out)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer b.closeAll()
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), 64<<20)
	for lines.Scan() {
		var m message
		if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
			continue // not a message: nobody to answer
		}
		b.fromClient(ctx, m)
	}
	return lines.Err()
}

func (b *Bridge) fromClient(ctx context.Context, m message) {
	method, id := m.method(), m["id"]
	switch {
	case method == "" && id != nil: // an answer to an agent's request
		b.mu.Lock()
		p, ok := b.pending[string(id)]
		delete(b.pending, string(id))
		b.mu.Unlock()
		if ok {
			m["id"] = p.id
			p.agent.send(m)
		}
	case method == "initialize":
		b.answer(id, map[string]any{
			"protocolVersion": 1,
			"agentCapabilities": map[string]any{
				"loadSession":        true,
				"promptCapabilities": map[string]any{"image": true, "embeddedContext": true},
				"mcpCapabilities":    map[string]any{"http": true, "sse": true},
			},
			"authMethods": []any{},
			"agentInfo":   map[string]any{"name": "kekkai", "title": "Kekkai", "version": b.version},
		})
	case method == "session/new" || method == "session/load" || method == "session/resume":
		go b.begin(ctx, m)
	default:
		b.mu.Lock()
		a := b.sessions[m.param("sessionId")]
		b.mu.Unlock()
		switch {
		case a != nil:
			a.forward(m)
		case id == nil: // a notification for no session of ours
		case method == "session/list":
			b.answer(id, map[string]any{"sessions": []any{}})
		case method == "authenticate":
			b.answer(id, map[string]any{})
		default:
			b.fail(id, errNoMethod, method+": no session of this bridge has that id")
		}
	}
}

// begin is a session made or taken up again: its agent is started in its sandbox, told what
// the client said of itself, and asked for the session with the sandbox's folder in place of
// the client's.
func (b *Bridge) begin(ctx context.Context, m message) {
	id, method := m["id"], m.method()
	var params map[string]any
	if err := json.Unmarshal(m["params"], &params); err != nil {
		b.fail(id, errBadRequest, "params: "+err.Error())
		return
	}
	cwd, _ := params["cwd"].(string)
	if cwd == "" {
		b.fail(id, errBadRequest, method+": no cwd")
		return
	}
	setup, cancel := context.WithTimeout(ctx, setupTime)
	defer cancel()
	conn, dir, err := b.open(setup, cwd)
	if err != nil {
		b.fail(id, errInternal, "kekkai: "+err.Error())
		return
	}
	a := b.start(conn)
	if _, err := a.call(setup, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{"fs": map[string]any{"readTextFile": false, "writeTextFile": false}, "terminal": false},
		"clientInfo":         map[string]any{"name": "kekkai", "version": b.version},
	}); err != nil {
		a.close()
		b.fail(id, errInternal, "kekkai: the agent in the sandbox: "+err.Error())
		return
	}
	params["cwd"] = dir
	params["mcpServers"] = reachable(params["mcpServers"])
	delete(params, "additionalDirectories") // the client's, not the sandbox's
	session, _ := params["sessionId"].(string)
	if session != "" { // taken up again: what the agent replays before it answers is this session's
		b.adopt(session, a)
	}
	result, err := a.call(setup, method, params)
	if err == nil && session == "" {
		var made struct {
			SessionID string `json:"sessionId"`
		}
		if json.Unmarshal(result, &made) != nil || made.SessionID == "" {
			err = fmt.Errorf("%s: no sessionId in %s", method, result)
		} else {
			b.adopt(made.SessionID, a)
		}
	}
	if err != nil {
		a.close()
		b.fail(id, errInternal, "kekkai: the agent in the sandbox: "+err.Error())
		return
	}
	b.send(message{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "result": result})
}

// reachable are the MCP servers a sandbox can use: those the agent reaches over the network. A
// command of the client's machine is not in the sandbox, and one the client serves itself, over
// its own connection, does not reach an agent the bridge started.
func reachable(servers any) []any {
	list, _ := servers.([]any)
	kept := []any{}
	for _, s := range list {
		server, _ := s.(map[string]any)
		if kind, _ := server["type"].(string); kind == "http" || kind == "sse" {
			kept = append(kept, server)
		}
	}
	return kept
}

func (b *Bridge) adopt(session string, a *agent) {
	b.mu.Lock()
	b.sessions[session] = a
	b.mu.Unlock()
}

func (b *Bridge) send(m message) {
	b.out.Lock()
	defer b.out.Unlock()
	_ = b.toClient.Encode(m)
}

func (b *Bridge) answer(id json.RawMessage, result any) {
	raw, _ := json.Marshal(result)
	b.send(message{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "result": raw})
}

func (b *Bridge) fail(id json.RawMessage, code int, text string) {
	if id == nil {
		return
	}
	raw, _ := json.Marshal(map[string]any{"code": code, "message": text})
	b.send(message{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "error": raw})
}

func (b *Bridge) closeAll() {
	b.mu.Lock()
	agents := map[*agent]bool{}
	for _, a := range b.sessions {
		agents[a] = true
	}
	b.mu.Unlock()
	for a := range agents {
		a.close()
	}
}

// agent is one agent in a sandbox: one session's, and its connection.
type agent struct {
	b    *Bridge
	conn io.ReadWriteCloser

	in      sync.Mutex // one message at a time to the agent
	toAgent *json.Encoder

	mu       sync.Mutex
	waiting  map[string]chan message // the bridge's own requests, by id
	inflight map[string]bool         // the client's requests it has not answered
	next     int
	done     chan struct{}
}

func (b *Bridge) start(conn io.ReadWriteCloser) *agent {
	a := &agent{b: b, conn: conn, toAgent: json.NewEncoder(conn), waiting: map[string]chan message{}, inflight: map[string]bool{}, done: make(chan struct{})}
	go a.read()
	return a
}

func (a *agent) send(m message) {
	a.in.Lock()
	defer a.in.Unlock()
	_ = a.toAgent.Encode(m)
}

// forward is a client's message for this agent's session, sent as it is: its answer comes back
// with the client's own id.
func (a *agent) forward(m message) {
	if id := m["id"]; id != nil {
		a.mu.Lock()
		a.inflight[string(id)] = true
		a.mu.Unlock()
	}
	a.send(m)
}

// call is the bridge's own request to the agent, and its result.
func (a *agent) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	a.mu.Lock()
	a.next++
	id := json.RawMessage(strconv.Quote("kekkai-" + strconv.Itoa(a.next)))
	answer := make(chan message, 1)
	a.waiting[string(id)] = answer
	a.mu.Unlock()
	raw, _ := json.Marshal(params)
	a.send(message{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "method": json.RawMessage(strconv.Quote(method)), "params": raw})
	select {
	case m := <-answer:
		if e := m["error"]; e != nil {
			var failure struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(e, &failure)
			return nil, fmt.Errorf("%s: %s", method, failure.Message)
		}
		return m["result"], nil
	case <-a.done:
		return nil, fmt.Errorf("%s: it ended before it answered", method)
	case <-ctx.Done():
		return nil, fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

func (a *agent) read() {
	defer a.ended()
	lines := bufio.NewScanner(a.conn)
	lines.Buffer(make([]byte, 64<<10), 64<<20)
	for lines.Scan() {
		var m message
		if err := json.Unmarshal(lines.Bytes(), &m); err != nil {
			continue
		}
		id := m["id"]
		switch {
		case m.method() == "" && id != nil: // an answer: the bridge's, or the client's
			a.mu.Lock()
			answer, ours := a.waiting[string(id)]
			delete(a.waiting, string(id))
			delete(a.inflight, string(id))
			a.mu.Unlock()
			if ours {
				answer <- m
			} else {
				a.b.send(m)
			}
		case id != nil: // a request of the agent's: its id may be another agent's too
			a.b.mu.Lock()
			a.b.next++
			ours := json.RawMessage(strconv.Quote("kekkai-" + strconv.Itoa(a.b.next)))
			a.b.pending[string(ours)] = pendingRequest{agent: a, id: id}
			a.b.mu.Unlock()
			m["id"] = ours
			a.b.send(m)
		default:
			a.b.send(m)
		}
	}
}

// ended is an agent gone: its sessions are, and the client's requests it never answered fail.
func (a *agent) ended() {
	close(a.done)
	_ = a.conn.Close()
	a.b.mu.Lock()
	for session, owner := range a.b.sessions {
		if owner == a {
			delete(a.b.sessions, session)
		}
	}
	for id, p := range a.b.pending {
		if p.agent == a {
			delete(a.b.pending, id)
		}
	}
	a.b.mu.Unlock()
	a.mu.Lock()
	unanswered := a.inflight
	a.inflight = map[string]bool{}
	a.mu.Unlock()
	for id := range unanswered {
		a.b.fail(json.RawMessage(id), errInternal, "kekkai: the agent in the sandbox ended")
	}
}

func (a *agent) close() { _ = a.conn.Close() }
