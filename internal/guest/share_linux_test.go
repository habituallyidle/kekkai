package guest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	host "github.com/habituallyidle/kekkai/internal/adapters/share"
)

// TestSharesOnARealKernel mounts shares with this machine's FUSE, through the guest's own mount
// and pump, served by the host's share server over a socket in place of vsock. It needs root and
// /dev/fuse (a privileged container will do), and is skipped without them.
func TestSharesOnARealKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("needs /dev/fuse")
	}
	dir := t.TempDir()
	rw, ro, outside := filepath.Join(dir, "rw"), filepath.Join(dir, "ro"), filepath.Join(dir, "outside")
	for _, d := range []string{rw, ro, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	must(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("host only"), 0o644))
	must(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(rw, "escape")))
	must(t, os.Symlink("../outside", filepath.Join(rw, "up")))
	must(t, os.WriteFile(filepath.Join(ro, "kept"), []byte("as it was"), 0o644))

	socket := filepath.Join(dir, "share.sock")
	unix, err := net.Listen("unix", socket)
	must(t, err)
	l := &listener{Listener: unix}
	go host.Serve(l, map[string]host.Folder{"rw": {Path: rw, Writable: true}, "ro": {Path: ro}})
	dialHost = func() (net.Conn, error) { return net.Dial("unix", socket) }

	mounts := map[string]string{}
	for name, writable := range map[string]bool{"rw": true, "ro": false} {
		s := share{name: name, target: filepath.Join(dir, "mnt-"+name), writable: writable}
		must(t, os.Mkdir(s.target, 0o755))
		dev, err := s.mount()
		must(t, err)
		go s.serve(dev)
		mounts[name] = s.target
		t.Cleanup(func() { _ = syscall.Unmount(s.target, syscall.MNT_DETACH) })
	}
	// The workload is another process, as in a sandbox: a process that serves a FUSE mount and
	// uses it too can deadlock in the kernel.
	cmd := exec.Command(os.Args[0], "-test.run=^TestShareWorkload$", "-test.v")
	cmd.Env = append(os.Environ(), "SHARE_WORKLOAD="+dir)
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	must(t, cmd.Start())
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	select {
	case err := <-waited:
		if err != nil || !strings.Contains(out.String(), "--- PASS: TestShareWorkload") {
			t.Fatalf("the workload failed: %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("the workload hangs\n%s", out.String())
	}
	// When the host goes away and comes back, the guest mounts the share again on a new
	// connection, and what it holds is served again.
	must(t, l.Close())
	l.closeAll()
	again, err := net.Listen("unix", socket)
	must(t, err)
	defer func() { _ = again.Close() }()
	go host.Serve(again, map[string]host.Folder{"rw": {Path: rw, Writable: true}, "ro": {Path: ro}})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		got, err := exec.CommandContext(ctx, "cat", filepath.Join(mounts["rw"], "n0")).Output()
		if err == nil && len(got) > 0 {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("the share is not served again once its host is back")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// listener keeps the host's connections, so that the test can end them as a host that goes away
// would.
type listener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *listener) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

// TestShareWorkload is the workload of TestSharesOnARealKernel, run by it in a process of its own.
func TestShareWorkload(t *testing.T) {
	dir := os.Getenv("SHARE_WORKLOAD")
	if dir == "" {
		t.Skip("run by TestSharesOnARealKernel")
	}
	rw, ro := filepath.Join(dir, "rw"), filepath.Join(dir, "ro")
	m, r := filepath.Join(dir, "mnt-rw"), filepath.Join(dir, "mnt-ro")
	// Files go both ways, big ones too.
	big := make([]byte, 5<<20+123)
	_, _ = rand.Read(big)
	must(t, os.WriteFile(filepath.Join(m, "big"), big, 0o644))
	if got, err := os.ReadFile(filepath.Join(rw, "big")); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("the host has %d bytes of big, %v", len(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(m, "big")); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("the guest reads %d bytes of big, %v", len(got), err)
	}
	// Folders, listing, renaming with something inside, removing.
	must(t, os.MkdirAll(filepath.Join(m, "a", "b"), 0o755))
	must(t, os.WriteFile(filepath.Join(m, "a", "b", "f"), []byte("f"), 0o644))
	held, err := os.Open(filepath.Join(m, "a", "b", "f"))
	must(t, err)
	must(t, os.Rename(filepath.Join(m, "a"), filepath.Join(m, "c")))
	if got, err := os.ReadFile(filepath.Join(rw, "c", "b", "f")); err != nil || string(got) != "f" {
		t.Fatalf("after the rename the host has %q, %v", got, err)
	}
	if got := make([]byte, 1); func() error { _, err := held.Read(got); return err }() != nil || got[0] != 'f' {
		t.Fatal("a file open before its folder was renamed cannot be read")
	}
	_ = held.Close()
	entries, err := os.ReadDir(m)
	must(t, err)
	if names := fmt.Sprint(namesOf(entries)); names != "[big c escape up]" {
		t.Fatalf("the share lists %s", names)
	}
	must(t, os.RemoveAll(filepath.Join(m, "c")))
	if _, err := os.Stat(filepath.Join(rw, "c")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("c is still on the host: %v", err)
	}
	// Truncating and changing modes, setuid stripped.
	must(t, os.Truncate(filepath.Join(m, "big"), 10))
	must(t, os.Chmod(filepath.Join(m, "big"), 0o4755))
	if fi, err := os.Stat(filepath.Join(rw, "big")); err != nil || fi.Size() != 10 || fi.Mode() != 0o755 {
		t.Fatalf("big on the host: %v %v", fi, err)
	}
	// Nothing outside the folder is reached, and no link or special file is made.
	// A link in the folder is shown as the link it is: the host never follows one, and the
	// guest's kernel resolves it in the guest's own files. (Here guest and host share one
	// machine, so following it would reach the host's; in a sandbox it reaches the VM's.)
	for name, want := range map[string]string{"escape": filepath.Join(dir, "outside", "secret"), "up": "../outside"} {
		fi, err := os.Lstat(filepath.Join(m, name))
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("%s is shown as %v, %v, not as a link", name, fi, err)
		}
		if got, err := os.Readlink(filepath.Join(m, name)); err != nil || got != want {
			t.Fatalf("%s links to %q, %v", name, got, err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(m, "planted")); err == nil {
		t.Fatal("a link was planted")
	}
	if err := syscall.Mkfifo(filepath.Join(m, "fifo"), 0o644); err == nil {
		t.Fatal("a FIFO was made")
	}
	if err := os.Link(filepath.Join(m, "big"), filepath.Join(m, "hard")); err == nil {
		t.Fatal("a hard link was made")
	}
	// Many at once.
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := filepath.Join(m, fmt.Sprintf("n%d", i))
			for j := range 20 {
				data := []byte(fmt.Sprint(i, j))
				if err := os.WriteFile(name, data, 0o644); err != nil {
					t.Error(err)
					return
				}
				if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, data) {
					t.Errorf("%s: %q %v", name, got, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	// A read-only share reads, and changes nothing.
	if got, err := os.ReadFile(filepath.Join(r, "kept")); err != nil || string(got) != "as it was" {
		t.Fatalf("ro/kept reads %q, %v", got, err)
	}
	for what, err := range map[string]error{
		"write":  os.WriteFile(filepath.Join(r, "kept"), []byte("changed"), 0o644),
		"create": os.WriteFile(filepath.Join(r, "new"), nil, 0o644),
		"mkdir":  os.Mkdir(filepath.Join(r, "d"), 0o755),
		"remove": os.Remove(filepath.Join(r, "kept")),
		"rename": os.Rename(filepath.Join(r, "kept"), filepath.Join(r, "moved")),
		"chmod":  os.Chmod(filepath.Join(r, "kept"), 0o777),
	} {
		if err == nil {
			t.Errorf("ro: %s worked", what)
		}
	}
	if got, err := os.ReadFile(filepath.Join(ro, "kept")); err != nil || string(got) != "as it was" {
		t.Fatalf("the host's ro/kept is %q, %v", got, err)
	}
	if entries, _ := os.ReadDir(ro); len(entries) != 1 {
		t.Fatalf("the host's ro has %d entries", len(entries))
	}
}

func namesOf(entries []os.DirEntry) []string {
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
