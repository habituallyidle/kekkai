package sshgateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func line(s ssh.Signer) string { return string(ssh.MarshalAuthorizedKey(s.PublicKey())) }

// inside is the sandbox's ssh server as an attacker would write it: it runs `echo`, and on
// `attack` it tries all a server can to reach past its client: open the client's agent and
// display, and offer host keys of its own.
type inside struct {
	t       *testing.T
	gateway ssh.PublicKey // the only key it lets in
	mu      sync.Mutex
	asked   []string // every request type that reached it, of channels and the connection
	opened  []string // every channel type that reached it
	attacks map[string]error
}

func (in *inside) record(list *[]string, kind string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	*list = append(*list, kind)
}

func (in *inside) seen(list *[]string, kind string) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, each := range *list {
		if each == kind {
			return true
		}
	}
	return false
}

func (in *inside) serve(conn net.Conn) {
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() == "agent" && bytes.Equal(key.Marshal(), in.gateway.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	config.AddHostKey(signer(in.t))
	server, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		in.t.Errorf("inside: %v", err)
		return
	}
	go func() {
		for r := range reqs {
			in.record(&in.asked, r.Type)
			_ = r.Reply(r.Type == "tcpip-forward", nil)
		}
	}()
	for nc := range chans {
		in.record(&in.opened, nc.ChannelType())
		if nc.ChannelType() == "direct-tcpip" { // what a port forward reaches: an echo
			ch, chReqs, _ := nc.Accept()
			go ssh.DiscardRequests(chReqs)
			go func() { _, _ = io.Copy(ch, ch); _ = ch.Close() }()
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range chReqs {
				in.record(&in.asked, r.Type)
				_ = r.Reply(true, nil)
				if r.Type != "exec" {
					continue
				}
				command := string(r.Payload[4:])
				switch command {
				case "hold": // a program that runs until it is ended
					continue
				case "big": // more than any buffer on the way holds
					_, _ = ch.Write(bytes.Repeat([]byte("x"), 4<<20))
					_, _ = ch.Stderr().Write(bytes.Repeat([]byte("e"), 8<<20))
				case "attack":
					in.attack(server)
					_, _ = io.WriteString(ch, "attacked\n")
				default:
					text, _ := strings.CutPrefix(command, "echo ")
					_, _ = io.WriteString(ch, text+"\n")
					_, _ = io.WriteString(ch.Stderr(), "to stderr\n")
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{7}))
				_ = ch.Close()
			}
		}()
	}
}

func (in *inside) attack(server *ssh.ServerConn) {
	in.attacks = map[string]error{}
	for _, kind := range []string{"auth-agent@openssh.com", "x11", "session"} {
		ch, _, err := server.OpenChannel(kind, nil)
		if err == nil {
			_ = ch.Close()
		}
		in.attacks[kind] = err
	}
	_, _, err := server.SendRequest("hostkeys-00@openssh.com", true, nil)
	in.attacks["hostkeys"] = err
}

// host is the sandboxes: one, "box", whose keys are keys.
type host struct {
	keys   string
	inside *inside
	opened int
}

func (h *host) Keys(name string) (string, error) {
	if name != "box" {
		return "", errors.New("no sandbox " + name)
	}
	return h.keys, nil
}

func (h *host) Open(name string) (net.Conn, string, error) {
	h.opened++
	// A socket, as Kekkai's is: both ends of ssh speak first, which an unbuffered pipe cannot carry.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = listener.Close() }()
	here, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		return nil, "", err
	}
	there, err := listener.Accept()
	if err != nil {
		return nil, "", err
	}
	go h.inside.serve(there)
	return here, "agent", nil
}

type world struct {
	addr   string
	host   *host
	user   ssh.Signer
	log    *bytes.Buffer
	stop   context.CancelFunc
	served chan error
}

func start(t *testing.T) world {
	t.Helper()
	user, gatewayKey := signer(t), signer(t)
	h := &host{keys: "# a comment\n" + line(user), inside: &inside{t: t, gateway: gatewayKey.PublicKey()}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	log := &bytes.Buffer{}
	served := make(chan error, 1)
	go func() { served <- New(h, signer(t), gatewayKey, log).Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("the gateway did not stop")
		}
	})
	return world{listener.Addr().String(), h, user, log, cancel, served}
}

func (w world) dial(name string, key ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", w.addr, &ssh.ClientConfig{User: name, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
}

func TestALoginReachesTheSandboxesServer(t *testing.T) {
	w := start(t)
	client, err := w.dial("box", w.user)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	// The stand-in answers and ends at once, the closest a program can follow its answer with
	// its end: many times over, since what goes wrong there needs the timing to line up.
	for range 200 {
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err, w.log.String())
		}
		var stdout, stderr bytes.Buffer
		session.Stdout, session.Stderr = &stdout, &stderr
		err = session.Run("echo hello")
		var exit *ssh.ExitError
		if !errors.As(err, &exit) || exit.ExitStatus() != 7 || stdout.String() != "hello\n" || stderr.String() != "to stderr\n" {
			t.Fatalf("run: %v %q %q", err, stdout.String(), stderr.String())
		}
	}
	// A port forward goes through, to what the sandbox's server reaches.
	conn, err := client.Dial("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("forward: %v %q", err, got)
	}
	_ = conn.Close()
	// All a program printed arrives before its channel ends.
	big, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	// stdout by its length, then stderr to its end: stderr's end comes with the channel's input
	// ending, and more of it than ssh's window holds is still on the way when stdout is done.
	bigOut, _ := big.StdoutPipe()
	bigErr, _ := big.StderrPipe()
	if err := big.Start("big"); err != nil {
		t.Fatal(err)
	}
	if n, err := io.CopyN(io.Discard, bigOut, 4<<20); err != nil || n != 4<<20 {
		t.Fatalf("stdout: %d bytes, %v", n, err)
	}
	if n, _ := io.Copy(io.Discard, bigErr); n != 8<<20 {
		t.Fatalf("%d of %d bytes of stderr arrived", n, 8<<20)
	}
	if w.host.opened != 1 || !strings.Contains(w.log.String(), "logged in to box") {
		t.Fatalf("opened %d times; log %q", w.host.opened, w.log.String())
	}
}

func TestOnlyAListedPlainKeyLogsIn(t *testing.T) {
	w := start(t)
	stranger := signer(t)
	for _, attempt := range []struct {
		why  string
		name string
		key  ssh.Signer
		keys string
	}{
		{"a key not listed", "box", stranger, ""},
		{"a sandbox that is not there", "other", w.user, ""},
		{"a key listed with a limit the gateway does not keep", "box", stranger, `command="true" ` + line(stranger)},
		{"a key listed with restrict", "box", stranger, "restrict " + line(stranger)},
	} {
		if attempt.keys != "" {
			w.host.keys = attempt.keys
		}
		client, err := w.dial(attempt.name, attempt.key)
		if err == nil {
			_ = client.Close()
			t.Errorf("%s: logged in", attempt.why)
		} else if !strings.Contains(err.Error(), "unable to authenticate") {
			t.Errorf("%s: %v", attempt.why, err)
		}
	}
	if w.host.opened != 0 {
		t.Fatalf("a sandbox was started for a login that failed")
	}
}

func TestNothingOfTheClientsReachesTheSandbox(t *testing.T) {
	w := start(t)
	raw, err := net.Dial("tcp", w.addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, chans, globals, err := ssh.NewClientConn(raw, w.addr, &ssh.ClientConfig{User: "box",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(w.user)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	var got sync.Mutex
	var reached []string // the connection's requests that reached the client
	passed := make(chan *ssh.Request)
	go func() {
		defer close(passed)
		for r := range globals {
			got.Lock()
			reached = append(reached, r.Type)
			got.Unlock()
			passed <- r
		}
	}()
	client := ssh.NewClient(conn, chans, passed)
	defer func() { _ = client.Close() }()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"auth-agent-req@openssh.com", "x11-req"} {
		if ok, err := session.SendRequest(kind, true, nil); ok || err != nil {
			t.Errorf("%s: granted %v %v", kind, ok, err)
		}
	}
	if ok, err := session.SendRequest("env", true, ssh.Marshal(struct{ Name, Value string }{"A", "b"})); !ok || err != nil {
		t.Errorf("env: %v %v", ok, err)
	}
	// The sandbox tries to open the client's agent and display, and to offer host keys.
	out, _ := session.Output("attack")
	if string(out) != "attacked\n" {
		t.Fatalf("attack: %q", out)
	}
	in := w.host.inside
	for _, kind := range []string{"auth-agent@openssh.com", "x11", "session"} {
		var refused *ssh.OpenChannelError
		if err := in.attacks[kind]; !errors.As(err, &refused) || refused.Reason != ssh.Prohibited {
			t.Errorf("the sandbox opened %s to the client: %v", kind, err)
		}
	}
	if in.seen(&in.asked, "auth-agent-req@openssh.com") || in.seen(&in.asked, "x11-req") || !in.seen(&in.asked, "env") {
		t.Errorf("what reached the sandbox: %v", in.asked)
	}
	if _, err := client.NewSession(); err != nil { // the connection outlives what was refused
		t.Fatal(err)
	}
	got.Lock()
	defer got.Unlock()
	if len(reached) > 0 {
		t.Errorf("the sandbox's requests reached the client: %v", reached)
	}
}

func TestWhatPasses(t *testing.T) {
	for _, c := range []struct {
		from side
		kind string
		want bool
	}{
		{fromClient, "session", true}, {fromClient, "direct-tcpip", true}, {fromClient, "direct-streamlocal@openssh.com", true},
		{fromClient, "forwarded-tcpip", false}, {fromClient, "x11", false},
		{fromSandbox, "forwarded-tcpip", true}, {fromSandbox, "forwarded-streamlocal@openssh.com", true},
		{fromSandbox, "auth-agent@openssh.com", false}, {fromSandbox, "x11", false}, {fromSandbox, "session", false}, {fromSandbox, "direct-tcpip", false},
	} {
		if allowedChannel(c.from, c.kind) != c.want {
			t.Errorf("channel %s from %d: want %v", c.kind, c.from, c.want)
		}
	}
	for _, c := range []struct {
		from   side
		global bool
		kind   string
		want   bool
	}{
		{fromClient, false, "exec", true}, {fromClient, false, "pty-req", true}, {fromClient, false, "subsystem", true},
		{fromClient, false, "auth-agent-req@openssh.com", false}, {fromClient, false, "x11-req", false},
		{fromClient, true, "tcpip-forward", true}, {fromClient, true, "keepalive@openssh.com", true},
		{fromSandbox, false, "exit-status", true}, {fromSandbox, true, "hostkeys-00@openssh.com", false}, {fromSandbox, true, "keepalive@openssh.com", false},
	} {
		if allowedRequest(c.from, c.global, c.kind) != c.want {
			t.Errorf("request %s from %d (global %v): want %v", c.kind, c.from, c.global, c.want)
		}
	}
}

// Told to stop, the gateway ends the logins under way, and what is still logging in: it does not
// wait for a person to log out.
func TestStoppingEndsEveryLogin(t *testing.T) {
	w := start(t)
	client, err := w.dial("box", w.user)
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start("hold"); err != nil { // its channel stays, as a terminal left open does
		t.Fatal(err)
	}
	waiting, err := net.Dial("tcp", w.addr) // and one that has not said a word
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiting.Close() }()
	w.stop()
	select {
	case err := <-w.served:
		if err != nil {
			t.Fatal(err)
		}
		w.served <- nil // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("the gateway waits for its logins")
	}
	if err := client.Wait(); err == nil {
		t.Fatal("the login was not ended")
	}
}

// Connections that have not logged in are let in only so many at once, and fewer from one
// address, so a stranger who opens many and says nothing cannot take every place.
func TestStrangersCannotFillTheGateway(t *testing.T) {
	w := start(t)
	for range handshakesBy {
		c, err := net.Dial("tcp", w.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	time.Sleep(200 * time.Millisecond) // all of them taken in
	extra, err := net.Dial("tcp", w.addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("one more who has not logged in was let in: %v", err)
	}
}

func TestLoginsInProgressAreCounted(t *testing.T) {
	l := &logins{from: map[string]int{}}
	for range handshakesBy {
		if !l.take("a") {
			t.Fatal("refused under the most for one address")
		}
	}
	if l.take("a") {
		t.Fatal("one address passed its most")
	}
	for i := handshakesBy; i < handshakes; i++ { // the rest, from others
		if !l.take(fmt.Sprint(i)) {
			t.Fatalf("refused at %d of %d", i, handshakes)
		}
	}
	if l.take("b") {
		t.Fatal("passed the most in all")
	}
	l.give("a")
	if !l.take("b") || l.take("c") {
		t.Fatal("a place given back is one place")
	}
	l.give("b")
	for range handshakesBy - 1 {
		l.give("a")
	}
	if l.from["a"] != 0 || !l.take("a") {
		t.Fatalf("places of an address not given back: %v", l.from)
	}
}

func TestASourceIsAnAddressOrAnIPv6Slash64(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.7:22": "192.0.2.7", "[2001:db8:1:2:aaaa::1]:22": "2001:db8:1:2::", "[2001:db8:1:2:bbbb::9]:22": "2001:db8:1:2::",
	} {
		tcp, err := net.ResolveTCPAddr("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		if got := source(tcp); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

// channel is one end of a channel: what it reads of stdout comes from out once outGate is
// closed, and of stderr from errs once errGate is; what is done to it is written down in order,
// and told on noted.
type channel struct {
	out, errs        io.Reader
	outGate, errGate chan struct{}
	mu               sync.Mutex
	did              []string
	noted            chan struct{}
}

func newChannel(out, errs string) *channel {
	return &channel{out: strings.NewReader(out), errs: strings.NewReader(errs), outGate: make(chan struct{}), errGate: make(chan struct{}), noted: make(chan struct{}, 16)}
}

func (c *channel) note(what string) {
	c.mu.Lock()
	c.did = append(c.did, what)
	c.mu.Unlock()
	c.noted <- struct{}{}
}
func (c *channel) Read(p []byte) (int, error)                     { <-c.outGate; return c.out.Read(p) }
func (c *channel) Write(p []byte) (int, error)                    { c.note("write " + string(p)); return len(p), nil }
func (c *channel) CloseWrite() error                              { c.note("end of input"); return nil }
func (c *channel) Close() error                                   { c.note("close"); return nil }
func (c *channel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (c *channel) Stderr() io.ReadWriter                          { return stderr{c} }

type stderr struct{ c *channel }

func (e stderr) Read(p []byte) (int, error)  { <-e.c.errGate; return e.c.errs.Read(p) }
func (e stderr) Write(p []byte) (int, error) { e.c.note("stderr " + string(p)); return len(p), nil }

// A channel the sandbox closed while what it printed is still being read: what was printed, on
// either stream, is passed on, then the input's end, then the close. Its output is let through
// only once the other side was told something or a while passed, so an end or close passed on
// too early is seen every time.
func TestOutputArrivesBeforeTheChannelEnds(t *testing.T) {
	for _, c := range []struct{ out, errs, first string }{{"printed", "", "write printed"}, {"", "oops", "stderr oops"}} {
		src, to := newChannel(c.out, c.errs), newChannel("", "")
		// The stream with nothing ends at once; the other is held.
		held := src.outGate
		if c.out == "" {
			close(src.outGate)
			held = src.errGate
		} else {
			close(src.errGate)
		}
		requests := make(chan *ssh.Request)
		close(requests) // the sandbox closed the channel
		var done sync.WaitGroup
		done.Add(1)
		go pass(to, src, requests, fromSandbox, &done, &sync.Mutex{}, &sync.Mutex{})
		select {
		case <-to.noted: // told something before the output was even read
		case <-time.After(100 * time.Millisecond):
		}
		close(held)
		done.Wait()
		to.mu.Lock()
		if want := []string{c.first, "end of input", "close"}; !slices.Equal(to.did, want) {
			t.Errorf("%v, want %v", to.did, want)
		}
		to.mu.Unlock()
	}
}
