package guest

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"
)

// A share is mounted with FUSE, and served by the host: the guest copies the kernel's requests
// to the host and the host's replies to the kernel, frame by frame, without reading them.
// Nothing here decides what the sandbox may do with the share's files; the host does.
const (
	shareMaxRead = 128 << 10 // the most data one read asks for (max_read); the host keeps max_write as low
	// shareFrame bounds one frame either way: the most data one carries, and its headers.
	shareFrame    = shareMaxRead + 4<<10
	shareRetry    = 100 * time.Millisecond
	shareRetryMax = 5 * time.Second
)

// MountShares mounts each granted share at /shares/NAME, read-only unless it is granted
// writable, and serves each from the host for as long as the guest runs. It returns once they
// are mounted, without waiting for the host: until the host answers, the kernel's requests wait.
func MountShares(granted map[string]bool) error {
	names := make([]string, 0, len(granted))
	for name := range granted {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := share{name: name, target: filepath.Join("/shares", name), writable: granted[name]}
		if err := os.MkdirAll(s.target, 0o755); err != nil {
			return err
		}
		dev, err := s.mount()
		if err != nil {
			return fmt.Errorf("mount share %s: %w", name, err)
		}
		go s.serve(dev)
	}
	return nil
}

type share struct {
	name, target string
	writable     bool
}

// mount opens a FUSE connection and mounts it. The descriptor is non-blocking so that the Go
// runtime polls it: closing it then ends a read that waits on it, and closing the last
// descriptor of a FUSE connection aborts the connection.
func (s share) mount() (*os.File, error) {
	fd, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	flags := uintptr(unix.MS_NOSUID | unix.MS_NODEV)
	if !s.writable {
		flags |= unix.MS_RDONLY
	}
	// No default_permissions: the host decides who may do what, not the guest's kernel.
	data := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,max_read=%d", fd, shareMaxRead)
	if err := unix.Mount("kekkai", s.target, "fuse.kekkai", flags, data); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/fuse"), nil
}

// serve carries the share's connection to the host, and when that ends, mounts the share
// afresh: the old mount's waiting requests fail instead of hanging, and what comes after is
// served by a new connection.
func (s share) serve(dev *os.File) {
	delay := shareRetry
	for {
		if pump(dev, s.dial()) {
			delay = shareRetry
		}
		_ = unix.Unmount(s.target, unix.MNT_DETACH)
		for {
			time.Sleep(delay)
			delay = min(2*delay, shareRetryMax)
			var err error
			if dev, err = s.mount(); err == nil {
				break
			}
			fmt.Fprintf(os.Stderr, "kekkai-guest: share %s: %v\n", s.name, err)
		}
	}
}

// dialHost reaches the host's share server.
var dialHost = func() (net.Conn, error) { return vsock.Dial(vsock.Host, SharePort, nil) }

// dial connects to the host's share server and names the share, trying until it can: the
// supervisor starts listening only after the VM has booted.
func (s share) dial() net.Conn {
	delay := shareRetry
	for {
		conn, err := dialHost()
		if err == nil {
			if _, err = conn.Write([]byte(s.name + "\n")); err == nil {
				return conn
			}
			_ = conn.Close()
		}
		time.Sleep(delay)
		delay = min(2*delay, shareRetryMax)
	}
}

// pump copies requests from the kernel to the host and replies from the host to the kernel
// until either side ends, then closes both, which aborts the FUSE connection. It reports
// whether the host replied at all.
func pump(dev *os.File, conn net.Conn) bool {
	end := func() { _ = conn.Close(); _ = dev.Close() }
	replied := make(chan bool, 1)
	go func() {
		defer end()
		replied <- replies(conn, dev)
	}()
	requests(dev, conn)
	end()
	return <-replied
}

// requests copies the kernel's requests to the host. One read of /dev/fuse is one request.
func requests(dev *os.File, conn net.Conn) {
	buf := make([]byte, shareFrame)
	for {
		n, err := dev.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			return
		}
	}
}

// replies copies the host's replies to the kernel, each in one write, as FUSE wants it. A frame
// is as long as its first four bytes say, little-endian, header included; one that cannot be a
// reply, or is longer than any reply can be, ends the connection.
func replies(conn net.Conn, dev *os.File) bool {
	const header = 16 // struct fuse_out_header: len, error, unique
	in := bufio.NewReaderSize(conn, 64<<10)
	buf := make([]byte, shareFrame)
	replied := false
	for {
		if _, err := io.ReadFull(in, buf[:4]); err != nil {
			return replied
		}
		n := binary.LittleEndian.Uint32(buf)
		if n < header || n > uint32(len(buf)) {
			return replied
		}
		if _, err := io.ReadFull(in, buf[4:n]); err != nil {
			return replied
		}
		replied = true
		// ENOENT: the request is no longer waiting (it was interrupted); the reply is dropped.
		if _, err := dev.Write(buf[:n]); err != nil && !errors.Is(err, unix.ENOENT) {
			return replied
		}
	}
}
