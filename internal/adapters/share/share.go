// Package share answers a sandbox's shares: host folders the operator offers to sandboxes by
// name. The guest's kernel mounts each share with FUSE, and the guest's agent copies the kernel's
// requests, unchanged, over one connection per share to the sandbox's supervisor, which answers
// them here from the folder.
//
// Nothing the guest sends is trusted. Every path is made by the share's table (core.ShareTable)
// from names it checked, and opened through an os.Root of the folder, so no request reaches a
// file outside it, even through a symbolic link; the table also decides what a read-only share
// refuses. The guest cannot make links or special files, cannot open anything but regular files
// and directories, and cannot make the host keep more than a fixed amount for it: frames, nodes,
// open files, directory listings and requests in flight are all bounded.
package share

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
)

// Folder is one share a sandbox was granted: the host folder, and whether it may be written.
type Folder struct {
	Path     string
	Writable bool
}

const (
	helloTimeout = 5 * time.Second
	maxShareName = 63
	maxGreeting  = 8 // connections that have not yet named their share
	maxNodes     = 65536
	maxHandles   = 1024
	maxIO        = 128 << 10 // the most one READ, WRITE or READDIR moves
	maxFrame     = maxIO + 4096
	inFlight     = 32
	maxListing   = 64 << 20 // bytes of directory listings one connection's open directories hold
)

// Serve accepts the guest's connections on l, one per mounted share, until l is closed.
//
// A connection starts with the share's name and a newline, then carries FUSE frames. A share has
// at most one connection at a time, so a guest cannot multiply what the host keeps for it.
func Serve(l net.Listener, folders map[string]Folder) {
	var mu sync.Mutex
	live := map[string]bool{}
	greeting := make(chan struct{}, maxGreeting)
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case greeting <- struct{}{}:
		default: // as many are still to say their share's name as a guest needs: this one waits for none
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { _ = conn.Close() }()
			r := bufio.NewReader(conn)
			name, ok := hello(conn, r)
			<-greeting
			folder, known := folders[name]
			if !ok || !known {
				return
			}
			mu.Lock()
			taken := live[name]
			live[name] = true
			mu.Unlock()
			if taken {
				return
			}
			defer func() { mu.Lock(); delete(live, name); mu.Unlock() }()
			s, err := newSession(folder)
			if err != nil {
				return
			}
			s.serve(conn, r)
		}()
	}
}

// hello reads the share's name, which must come soon and be short.
func hello(conn net.Conn, r *bufio.Reader) (string, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(helloTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	var name []byte
	for len(name) <= maxShareName {
		c, err := r.ReadByte()
		if err != nil {
			return "", false
		}
		if c == '\n' {
			return string(name), len(name) > 0
		}
		name = append(name, c)
	}
	return "", false
}

// session is one connection's share: the folder, and the guest's view of it.
type session struct {
	root *os.Root
	w    io.Writer
	out  sync.Mutex // one reply is written at a time

	// mu guards the table and the listing count. Requests that change the folder's names hold
	// it from finding their paths to telling the table what they did, so the table follows the
	// folder in the order the changes were made.
	mu     sync.Mutex
	table  *core.ShareTable[*handle]
	listed int
}

// handle is what the host keeps for an open file or directory: the file, or for a directory
// the listing read when it was opened.
type handle struct {
	file   *os.File // nil for a directory
	append bool
	dir    []dirent
	size   int // what dir counts against maxListing
}

type dirent struct {
	name string
	ino  uint64
	typ  uint32
}

func (h *handle) close() {
	if h.file != nil {
		_ = h.file.Close()
	}
}

func newSession(folder Folder) (*session, error) {
	root, err := os.OpenRoot(folder.Path)
	if err != nil {
		return nil, err
	}
	return &session{root: root, table: core.NewShareTable[*handle](!folder.Writable, maxNodes, maxHandles)}, nil
}

// serve answers frames until the connection ends, then closes what the guest left open.
func (s *session) serve(conn net.Conn, r io.Reader) {
	s.w = conn
	var wg sync.WaitGroup
	defer func() {
		_ = conn.Close() // fails replies still being written
		wg.Wait()
		s.mu.Lock()
		files := s.table.Files()
		s.mu.Unlock()
		for _, h := range files {
			h.close()
		}
		_ = s.root.Close()
	}()
	first, ok := readFrame(r)
	if !ok || first.op != opInit || !s.init(first) {
		return
	}
	slots := make(chan struct{}, inFlight)
	for {
		req, ok := readFrame(r)
		if !ok {
			return
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			out, err := s.handle(req)
			if !errors.Is(err, errNoReply) {
				s.reply(req.unique, out, err)
			}
		}()
	}
}

// readFrame reads one request. A frame shorter than its header or longer than any request this
// host takes ends the connection: its length is all that delimits the next frame.
func readFrame(r io.Reader) (request, bool) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return request{}, false
	}
	n := le.Uint32(size[:])
	if n < inHeaderSize || n > maxFrame {
		return request{}, false
	}
	b := make([]byte, n)
	copy(b, size[:])
	if _, err := io.ReadFull(r, b[4:]); err != nil {
		return request{}, false
	}
	return request{
		op: le.Uint32(b[4:]), unique: le.Uint64(b[8:]), node: le.Uint64(b[16:]),
		uid: le.Uint32(b[24:]), gid: le.Uint32(b[28:]), body: b[inHeaderSize:],
	}, true
}

func (s *session) reply(unique uint64, out []byte, err error) {
	var status int32
	if err != nil {
		status, out = -int32(errnoOf(err)), nil
	}
	b := make([]byte, outHeaderSize, outHeaderSize+len(out))
	le.PutUint32(b, uint32(outHeaderSize+len(out)))
	le.PutUint32(b[4:], uint32(status))
	le.PutUint64(b[8:], unique)
	s.out.Lock()
	defer s.out.Unlock()
	_, _ = s.w.Write(append(b, out...))
}

// init answers the kernel's first request, and reports whether it speaks a protocol this host
// does.
func (s *session) init(r request) bool {
	d := decoder{b: r.body}
	major, minor, readahead, flags := d.u32(), d.u32(), d.u32(), d.u32()
	if d.bad || major != kernelMajor || minor < oldestMinor {
		return false
	}
	b := make([]byte, 0, 64)
	for _, v := range []uint32{kernelMajor, min(minor, newestMinor), readahead, flags & (initAsyncRead | initBigWrites | initParallelDirops)} {
		b = le.AppendUint32(b, v)
	}
	b = le.AppendUint16(b, 16) // max_background
	b = le.AppendUint16(b, 12) // congestion_threshold
	b = le.AppendUint32(b, maxIO)
	b = le.AppendUint32(b, 1) // time_gran: nanoseconds
	b = append(b, make([]byte, 64-len(b))...)
	s.reply(r.unique, b, nil)
	return true
}
