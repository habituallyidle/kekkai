package guest

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
)

// leftInTerminal is how many reads empty a terminal of what a program printed before it ended,
// with room: the kernel holds a few thousand bytes, a read takes 32 KiB.
const leftInTerminal = 8

// frames writes a terminal's frames to the stream, one at a time.
type frames struct {
	mu  sync.Mutex
	out io.Writer
}

func (f *frames) send(kind byte, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.out.Write(append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(payload))), payload...))
	return err
}

// readFrame reads one frame, refusing one larger than the protocol allows.
func readFrame(in *bufio.Reader, payload []byte) (kind byte, data []byte, err error) {
	var header [5]byte
	if _, err = io.ReadFull(in, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[1:])
	if size > core.MaxTerminalFrame {
		return 0, nil, io.ErrShortBuffer
	}
	_, err = io.ReadFull(in, payload[:size])
	return header[0], payload[:size], err
}

// terminal runs one program on a terminal of its own and turns the connection into that
// terminal's stream (core.TerminalData and the frames beside it). The program leads a session
// whose terminal this is, so what a person expects of one holds: a full-screen program can
// draw, Ctrl-C is the program's to hear, and when the stream closes the program is hung up
// on. What it left running in a session of its own, such as a tmux server, stays.
func (s *server) terminal(w http.ResponseWriter, r *http.Request) {
	var req core.TerminalRequest
	err := json.Unmarshal([]byte(r.URL.Query().Get("q")), &req)
	if err == nil {
		req, err = req.Normalize()
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid terminal request"})
		return
	}
	sandbox, given := s.environment(w)
	if !given {
		return
	}
	master, slave, err := openPTY(s.cfg)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "no terminal can be made here: " + err.Error()})
		return
	}
	defer func() { _ = master.Close() }()
	_ = resizePTY(master, req.Rows, req.Cols)
	env := environment(s.cfg, sandbox, map[string]string{"TERM": req.Term})
	cmd := &exec.Cmd{Path: locate(req.Argv[0], s.cfg), Args: req.Argv, Dir: s.cfg.dir(""), Env: env, Stdin: slave, Stdout: slave, Stderr: slave}
	cmd.SysProcAttr = procAttr(s.cfg)
	// A session of its own, with the terminal (its standard input) as that session's.
	cmd.SysProcAttr.Setpgid, cmd.SysProcAttr.Setsid, cmd.SysProcAttr.Setctty = false, true, true
	err = cmd.Start()
	_ = slave.Close() // the program has it now
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "cannot run " + req.Argv[0] + ": " + err.Error()})
		return
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	// hangUp ends what is left of the session when the other end has gone.
	hangUp := func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-exited
		}
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		hangUp()
		writeJSON(w, 500, map[string]string{"error": "cannot take over the connection"})
		return
	}
	conn, buffered, err := hijacker.Hijack()
	if err != nil {
		hangUp()
		return
	}
	defer func() { _ = conn.Close() }()
	if _, err := buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: terminal\r\n\r\n"); err != nil || buffered.Flush() != nil {
		hangUp()
		return
	}
	out := &frames{out: conn}
	printed := make(chan struct{})
	var pieces atomic.Int64 // read from the terminal, and counted again once sent on
	go func() {             // what the program prints
		defer close(printed)
		buffer := make([]byte, 32<<10)
		for {
			n, err := master.Read(buffer)
			if n > 0 {
				pieces.Add(1)
				if out.send(core.TerminalData, buffer[:n]) != nil {
					return
				}
				pieces.Add(1)
			}
			if err != nil {
				return // every holder of the terminal has let go of it
			}
		}
	}()
	gone := make(chan struct{})
	go func() { // what is typed, and the size of the window it is typed in
		defer close(gone)
		payload := make([]byte, core.MaxTerminalFrame)
		for {
			kind, data, err := readFrame(buffered.Reader, payload)
			if err != nil {
				return
			}
			switch {
			case kind == core.TerminalData:
				_, _ = master.Write(data) // a program that is over takes nothing: its end is told below
			case kind == core.TerminalResize && len(data) == 4:
				_ = resizePTY(master, binary.BigEndian.Uint16(data), binary.BigEndian.Uint16(data[2:]))
			}
		}
	}()
	select {
	case <-gone:
		hangUp()
		return
	case <-exited:
	}
	// The program is over. What it printed last is waited for, however slowly the other end
	// takes it. Something it left behind may hold the terminal open for ever, or go on printing
	// for ever, and is not: the wait ends once nothing has been read for a while and nothing
	// is being sent, or once more was read than a terminal holds of what a program printed.
	atExit := pieces.Load()
	for waiting := true; waiting; {
		before := pieces.Load()
		select {
		case <-printed:
			waiting = false
		case <-gone:
			return
		case <-time.After(200 * time.Millisecond):
			waiting = (before%2 == 1 || pieces.Load() != before) && before-atExit < 2*leftInTerminal
		}
	}
	code := cmd.ProcessState.ExitCode()
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		code = 128 + int(status.Signal())
	}
	_ = out.send(core.TerminalExit, binary.BigEndian.AppendUint32(nil, uint32(code)))
}
