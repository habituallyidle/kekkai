// Package guestrpc speaks the guest agent's HTTP protocol over whatever stream the host gives
// for a sandbox: a vsock tunnel under Firecracker, a Unix socket locally.
package guestrpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
)

// Dial opens a stream to the agent of one sandbox.
type Dial func(ctx context.Context, id core.ID) (net.Conn, error)

type Client struct{ dial Dial }

func New(dial Dial) *Client { return &Client{dial: dial} }

func (c *Client) do(ctx context.Context, id core.ID, method, path string, body []byte, limit int64) (int, []byte, error) {
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return c.dial(ctx, id) },
	}}
	req, err := http.NewRequestWithContext(ctx, method, "http://guest"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return resp.StatusCode, data, err
}

func guestError(status int, data []byte) error {
	var answer struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &answer)
	if answer.Error == "" {
		answer.Error = "guest answered " + strconv.Itoa(status)
	}
	switch status {
	case 400, 413:
		return fmt.Errorf("%w: %s", core.ErrInvalid, answer.Error)
	case 404:
		return fmt.Errorf("%w: %s", core.ErrNotFound, answer.Error)
	case 409: // asked for a program before its start had given the agent the environment
		return fmt.Errorf("%w: %s", core.ErrNotReady, answer.Error)
	}
	return errors.New(answer.Error)
}

// Ready waits until the agent answers, or ctx ends.
func (c *Client) Ready(ctx context.Context, id core.ID) error {
	var last error
	for {
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		status, _, err := c.do(attempt, id, "GET", "/health", nil, 4096)
		cancel()
		if err == nil && status == 200 {
			return nil
		}
		if last = err; err == nil {
			last = fmt.Errorf("guest health answered %d", status)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("guest agent did not answer: %w", last)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// SetClock gives the guest the host's time, read as the request is made.
func (c *Client) SetClock(ctx context.Context, id core.ID) error {
	body, _ := json.Marshal(map[string]int64{"unixNanos": time.Now().UnixNano()})
	status, data, err := c.do(ctx, id, "PUT", "/clock", body, 4096)
	if status == 404 {
		return nil // memory saved before agents had a clock route: it wakes as it always did
	}
	if err == nil && status != 200 {
		err = guestError(status, data)
	}
	return err
}

func (c *Client) Shutdown(ctx context.Context, id core.ID) error {
	_, _, err := c.do(ctx, id, "POST", "/shutdown", nil, 4096)
	return err
}

func (c *Client) Exec(ctx context.Context, id core.ID, req core.ExecRequest) (core.ExecResult, error) {
	var result core.ExecResult
	body, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(req.TimeoutSeconds+15)*time.Second)
	defer cancel()
	status, data, err := c.do(ctx, id, "POST", "/exec", body, 4*core.MaxOutputBytes)
	if err != nil {
		return result, err
	}
	if status != 200 {
		return result, guestError(status, data)
	}
	return result, json.Unmarshal(data, &result)
}

func (c *Client) ReadFile(ctx context.Context, id core.ID, path string) ([]byte, error) {
	status, data, err := c.do(ctx, id, "GET", "/files?path="+url.QueryEscape(path), nil, core.MaxFileBytes+1)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, guestError(status, data)
	}
	return data, nil
}

func (c *Client) WriteFile(ctx context.Context, id core.ID, path string, content []byte, mode uint32) error {
	query := "/files?path=" + url.QueryEscape(path) + "&mode=" + strconv.FormatUint(uint64(mode), 8)
	status, data, err := c.do(ctx, id, "PUT", query, content, 4096)
	if err != nil {
		return err
	}
	if status != 200 {
		return guestError(status, data)
	}
	return nil
}

type stream struct {
	net.Conn
	reader *bufio.Reader
}

func (s *stream) Read(p []byte) (int, error) { return s.reader.Read(p) }

// Forward asks the agent to connect the stream to a port on the sandbox's loopback interface.
func (c *Client) Forward(ctx context.Context, id core.ID, port int) (io.ReadWriteCloser, error) {
	conn, err := c.dial(ctx, id)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /forward?port=%d HTTP/1.1\r\nHost: guest\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n", port); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		if resp.StatusCode == http.StatusBadGateway {
			return nil, fmt.Errorf("%w: %d", core.ErrRefused, port)
		}
		return nil, fmt.Errorf("guest answered %d to forward", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return &stream{Conn: conn, reader: reader}, nil
}

// SetEnv hands the agent what every program in the sandbox starts with.
func (c *Client) SetEnv(ctx context.Context, id core.ID, env string) error {
	body := env
	if body == "" {
		body = "{}"
	}
	status, data, err := c.do(ctx, id, "PUT", "/env", []byte(body), 4096)
	if err != nil {
		return err
	}
	if status == 404 && env == "" {
		return nil // an agent from before env: it has none to wait for, and none was asked for
	}
	if status == 404 {
		return errors.New("the image's guest agent is older than env: build the image again with this release's kekkai-guest")
	}
	if status != 200 {
		return guestError(status, data)
	}
	return nil
}

// StartWorkload hands the agent the program the sandbox boots into.
func (c *Client) StartWorkload(ctx context.Context, id core.ID, workload string) error {
	status, data, err := c.do(ctx, id, "POST", "/workload", []byte(workload), 4096)
	if err != nil {
		return err
	}
	if status != 200 {
		return guestError(status, data)
	}
	return nil
}

// Sync asks the guest to flush its disk.
func (c *Client) Sync(ctx context.Context, id core.ID) error {
	status, data, err := c.do(ctx, id, "POST", "/sync", nil, 4096)
	if err != nil {
		return err
	}
	if status != 200 {
		return guestError(status, data)
	}
	return nil
}

// Terminal is one program on a terminal inside a sandbox. Write is what is typed, Read what the
// program prints; Read ends with io.EOF once the program has, and then Exit is its code.
type Terminal struct {
	conn   net.Conn
	reader *bufio.Reader
	write  sync.Mutex
	rest   []byte // of a frame that did not fit the last Read
	// Exit is the program's exit code once Read has returned io.EOF: 128 plus the signal's
	// number when a signal ended it.
	Exit int
}

func (t *Terminal) send(kind byte, payload []byte) error {
	t.write.Lock()
	defer t.write.Unlock()
	_, err := t.conn.Write(append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(payload))), payload...))
	return err
}

func (t *Terminal) Write(p []byte) (int, error) {
	for sent := 0; sent < len(p); {
		piece := p[sent:min(len(p), sent+core.MaxTerminalFrame)]
		if err := t.send(core.TerminalData, piece); err != nil {
			return sent, err
		}
		sent += len(piece)
	}
	return len(p), nil
}

// Resize tells the program the size of the window it is shown in.
func (t *Terminal) Resize(rows, cols uint16) error {
	return t.send(core.TerminalResize, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, rows), cols))
}

func (t *Terminal) Read(p []byte) (int, error) {
	for len(t.rest) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(t.reader, header[:]); err != nil {
			return 0, fmt.Errorf("the sandbox's terminal was cut off: %w", err)
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size > core.MaxTerminalFrame {
			return 0, errors.New("the sandbox's terminal sent a frame larger than agreed")
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(t.reader, payload); err != nil {
			return 0, fmt.Errorf("the sandbox's terminal was cut off: %w", err)
		}
		switch header[0] {
		case core.TerminalData:
			t.rest = payload
		case core.TerminalExit:
			if size != 4 {
				return 0, errors.New("the sandbox's terminal ended without an exit code")
			}
			t.Exit = int(binary.BigEndian.Uint32(payload))
			return 0, io.EOF
		}
	}
	n := copy(p, t.rest)
	t.rest = t.rest[n:]
	return n, nil
}

// Close hangs up: the program is told its terminal is gone.
func (t *Terminal) Close() error { return t.conn.Close() }

// Terminal starts a program on a terminal of its own inside the sandbox.
func (c *Client) Terminal(ctx context.Context, id core.ID, req core.TerminalRequest) (*Terminal, error) {
	req, err := req.Normalize()
	if err != nil {
		return nil, err
	}
	conn, err := c.dial(ctx, id)
	if err != nil {
		return nil, err
	}
	asked, _ := json.Marshal(req)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET /terminal?q=%s HTTP/1.1\r\nHost: guest\r\nConnection: Upgrade\r\nUpgrade: terminal\r\n\r\n", url.QueryEscape(string(asked))); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = conn.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, errors.New("the image's guest agent is older than terminals: build the image again with this release's kekkai-guest")
		}
		return nil, guestError(resp.StatusCode, data)
	}
	_ = conn.SetDeadline(time.Time{})
	return &Terminal{conn: conn, reader: reader}, nil
}
