// Package sshgateway is an ssh server whose login name is a sandbox's: a key the sandbox's keys
// list logs in, and the connection goes on to the ssh server inside, which the gateway logs in to
// with a key of its own. It ends ssh on both sides and passes channels between them, so it decides
// what passes: a client's own forwards and sessions, never its agent or display, and nothing the
// sandbox opens or asks of the client but the replies to the client's own forwards.
package sshgateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	handshakeTime = 30 * time.Second // to log in, on either side
	connections   = 64               // at once
	handshakes    = 16               // of them still logging in: those cannot fill every place
	handshakesBy  = 4                // still logging in from one address: one host cannot fill those
	sandboxField  = "kekkai-sandbox" // in a login's permissions: the sandbox its key was checked for
)

// Sandboxes is what the gateway asks of the host.
type Sandboxes interface {
	// Keys is the authorized_keys text of the sandbox name: the keys that may log in to it.
	Keys(name string) (string, error)
	// Open starts the sandbox name if it is not running and connects to its ssh server; user is
	// the account to log in as. A start runs to its end: one cut short would leave half a VM.
	Open(name string) (conn net.Conn, user string, err error)
}

// Gateway serves ssh logins to sandboxes.
type Gateway struct {
	sandboxes Sandboxes
	server    *ssh.ServerConfig
	key       ssh.Signer // the gateway's own, which every sandbox's server lets in
	log       io.Writer
}

// New is a gateway with its host key and the key it logs in to sandboxes with.
func New(sandboxes Sandboxes, hostKey, clientKey ssh.Signer, log io.Writer) *Gateway {
	g := &Gateway{sandboxes: sandboxes, key: clientKey, log: log}
	g.server = &ssh.ServerConfig{
		ServerVersion:     "SSH-2.0-kekkai",
		MaxAuthTries:      6,
		PublicKeyCallback: g.admit,
	}
	g.server.AddHostKey(hostKey)
	return g
}

// admit lets key in as name when the sandbox's keys list it, as a plain key: a line with options
// (command=, from=, restrict...) is a limit the gateway does not keep, so it lets nobody in.
// ssh lets a client ask whether a key would do before signing with it, so someone holding only
// a listed public key learns which names it reaches; the names are not secrets.
func (g *Gateway) admit(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	denied := errors.New("denied")
	text, err := g.sandboxes.Keys(meta.User())
	if err != nil {
		return nil, denied
	}
	offered := string(key.Marshal())
	for rest := []byte(text); len(rest) > 0; {
		listed, _, options, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			break // nothing more that parses
		}
		rest = next
		if len(options) == 0 && string(listed.Marshal()) == offered {
			return &ssh.Permissions{Extensions: map[string]string{sandboxField: meta.User()}}, nil
		}
	}
	return nil, denied
}

// Serve answers on listener until ctx ends, then ends every connection and waits for them.
func (g *Gateway) Serve(ctx context.Context, listener net.Listener) error {
	defer context.AfterFunc(ctx, func() { _ = listener.Close() })()
	slots, pending := make(chan struct{}, connections), &logins{from: map[string]int{}}
	var live sync.WaitGroup
	defer live.Wait()
	for {
		conn, err := listener.Accept()
		switch {
		case ctx.Err() != nil:
			if err == nil {
				_ = conn.Close()
			}
			return nil
		case errors.Is(err, net.ErrClosed):
			return err
		case err != nil: // out of files, say: the next may be let in
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		default: // full: one more would be one more to wait out
			_ = conn.Close()
			continue
		}
		host := source(conn.RemoteAddr())
		if !pending.take(host) {
			<-slots
			_ = conn.Close()
			continue
		}
		live.Add(1)
		go func() {
			defer func() { <-slots; live.Done() }()
			g.serve(ctx, conn, func() { pending.give(host) })
		}()
	}
}

// source is who a connection comes from, for counting: its IPv4 address, or its IPv6 /64, the
// least one host is given.
func source(addr net.Addr) string {
	host, _, _ := net.SplitHostPort(addr.String())
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return host
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// logins counts the connections still logging in, in all and from each source.
type logins struct {
	mu   sync.Mutex
	all  int
	from map[string]int
}

func (l *logins) take(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.all >= handshakes || l.from[host] >= handshakesBy {
		return false
	}
	l.all++
	l.from[host]++
	return true
}

func (l *logins) give(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all--
	if l.from[host]--; l.from[host] == 0 {
		delete(l.from, host)
	}
}

// serve is one connection; loggedIn gives back its place among those logging in.
func (g *Gateway) serve(ctx context.Context, conn net.Conn, loggedIn func()) {
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })() // told to stop: so is every login
	_ = conn.SetDeadline(time.Now().Add(handshakeTime))
	client, clientChans, clientReqs, err := ssh.NewServerConn(conn, g.server)
	loggedIn()
	if err != nil {
		return
	}
	defer func() { _ = client.Close() }()
	_ = conn.SetDeadline(time.Time{})
	// The name its key was checked for: what admit returned for the key that logged in.
	name := client.Permissions.Extensions[sandboxField]
	_, _ = fmt.Fprintf(g.log, "ssh: %s logged in to %s\n", client.RemoteAddr(), name)
	inside, user, err := g.sandboxes.Open(name)
	if err != nil {
		_, _ = fmt.Fprintf(g.log, "ssh: %s: %v\n", name, err)
		return
	}
	defer func() { _ = inside.Close() }()
	_ = inside.SetDeadline(time.Now().Add(handshakeTime))
	sandbox, sandboxChans, sandboxReqs, err := ssh.NewClientConn(inside, name, &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(g.key)},
		// The way in is Kekkai's own, to this sandbox and no other: there is no one between to
		// tell apart from it. Its key is the sandbox's to change, so pinning it would prove nothing.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // see above
	})
	if err != nil {
		_, _ = fmt.Fprintf(g.log, "ssh: %s: its server: %v\n", name, err)
		return
	}
	defer func() { _ = sandbox.Close() }()
	_ = inside.SetDeadline(time.Time{})
	relay(client, sandbox, clientChans, sandboxChans, clientReqs, sandboxReqs)
}

// side is who asks.
type side int

const (
	fromClient side = iota
	fromSandbox
)

// allowedChannel is whether a channel the side opens is passed on.
func allowedChannel(from side, kind string) bool {
	if from == fromClient {
		return kind == "session" || kind == "direct-tcpip" || kind == "direct-streamlocal@openssh.com"
	}
	// What the sandbox may open: connections to a forward the client asked for, never the
	// client's agent or display.
	return kind == "forwarded-tcpip" || kind == "forwarded-streamlocal@openssh.com"
}

// allowedRequest is whether a request the side makes, of a channel or of the connection, is
// passed on.
func allowedRequest(from side, global bool, kind string) bool {
	switch {
	case from == fromSandbox && global:
		// Its host keys (hostkeys-00@openssh.com) would be taken for the gateway's.
		return false
	case from == fromClient && !global:
		return kind != "auth-agent-req@openssh.com" && kind != "x11-req"
	}
	return true
}

// relay passes what is allowed between two connections until either ends.
func relay(client, sandbox ssh.Conn, clientChans, sandboxChans <-chan ssh.NewChannel, clientReqs, sandboxReqs <-chan *ssh.Request) {
	go func() { _ = client.Wait(); _ = sandbox.Close() }()
	go func() { _ = sandbox.Wait(); _ = client.Close() }()
	go globals(sandbox, clientReqs, fromClient)
	go globals(client, sandboxReqs, fromSandbox)
	go channels(client, sandboxChans, fromSandbox)
	channels(sandbox, clientChans, fromClient)
}

func globals(to ssh.Conn, requests <-chan *ssh.Request, from side) {
	for r := range requests {
		ok, payload := false, []byte(nil)
		if allowedRequest(from, true, r.Type) {
			ok, payload, _ = to.SendRequest(r.Type, r.WantReply, r.Payload)
		}
		if r.WantReply {
			_ = r.Reply(ok, payload)
		}
	}
}

func channels(to ssh.Conn, opened <-chan ssh.NewChannel, from side) {
	for asked := range opened {
		if !allowedChannel(from, asked.ChannelType()) {
			_ = asked.Reject(ssh.Prohibited, "not through the kekkai gateway")
			continue
		}
		go func() {
			there, thereReqs, err := to.OpenChannel(asked.ChannelType(), asked.ExtraData())
			if err != nil {
				var refused *ssh.OpenChannelError
				if errors.As(err, &refused) {
					_ = asked.Reject(refused.Reason, refused.Message)
				} else {
					_ = asked.Reject(ssh.ConnectionFailed, "the other side is gone")
				}
				return
			}
			here, hereReqs, err := asked.Accept()
			if err != nil {
				_ = there.Close()
				return
			}
			join(here, there, hereReqs, thereReqs, from)
		}()
	}
}

// join passes data and requests between a channel opened by from (here) and its other end (there)
// until both are closed. Each direction ends its far end's input, and closes it, only once all it
// read of both streams was passed on: what a program printed before exiting arrives before either.
func join(here, there ssh.Channel, hereReqs, thereReqs <-chan *ssh.Request, from side) {
	other := fromSandbox
	if from == fromSandbox {
		other = fromClient
	}
	var done sync.WaitGroup
	var hereReplying, thereReplying sync.Mutex
	done.Add(2)
	go pass(there, here, hereReqs, from, &done, &hereReplying, &thereReplying)
	go pass(here, there, thereReqs, other, &done, &thereReplying, &hereReplying)
	done.Wait()
}

// srcReplying is held while a request of src waits for its answer from to; toReplying, the same
// of to's. Closing to waits for it: a program that answers and ends at once has its answer
// passed on before the channel is closed.
func pass(to, src ssh.Channel, requests <-chan *ssh.Request, from side, done *sync.WaitGroup, srcReplying, toReplying *sync.Mutex) {
	defer done.Done()
	copied := make(chan struct{})
	go func() {
		var streams sync.WaitGroup
		streams.Add(1)
		go func() { _, _ = io.Copy(to.Stderr(), src.Stderr()); streams.Done() }()
		_, _ = io.Copy(to, src)
		streams.Wait()
		_ = to.CloseWrite() // after both: input that ended ends both streams at the other end
		close(copied)
	}()
	for r := range requests { // ends when src is closed
		srcReplying.Lock()
		ok := false
		if allowedRequest(from, false, r.Type) {
			ok, _ = to.SendRequest(r.Type, r.WantReply, r.Payload)
		}
		if r.WantReply {
			_ = r.Reply(ok, nil)
		}
		srcReplying.Unlock()
	}
	<-copied
	toReplying.Lock()
	_ = to.Close()
	toReplying.Unlock()
}
