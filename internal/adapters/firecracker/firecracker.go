// Package firecracker runs each sandbox as a Firecracker microVM. Each sandbox owns a
// directory holding its disk (a clone of the image's root filesystem), the VMM's API socket,
// the vsock socket and the console log.
//
// None of this needs root. Firecracker runs as the user who runs kekkai, and three things confine it:
//
//   - a jail (internal/platform/jail): its own user, mount, network, IPC and UTS namespaces,
//     a root holding only its executable, the kernel, /dev/kvm and this sandbox's directory,
//     and no capabilities;
//   - a systemd scope with memory, CPU and task limits;
//   - Firecracker's own seccomp filters.
//
// A VM has no network device. A sandbox with an egress list reaches the outside only through
// the proxy its supervisor runs for it (ServeEgress, internal/platform/egress), over vsock.
// A sandbox with shares reaches their folders only through its supervisor too (ListenShares).
package firecracker

import (
	"bufio"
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
	"syscall"
	"time"

	"github.com/habituallyidle/kekkai/internal/core"
	"github.com/habituallyidle/kekkai/internal/platform/egress"
	"github.com/habituallyidle/kekkai/internal/platform/jail"
	"github.com/habituallyidle/kekkai/internal/platform/logfile"
	"github.com/habituallyidle/kekkai/internal/platform/procid"
)

type Config struct {
	Root   string // one directory per sandbox
	Images string // <Images>/<name>/rootfs.ext4
	// Volumes holds <name>.ext4, one per volume. It must be on the file system of Root: a
	// sandbox gets its volume as a hard link in its own directory, which is all its jail sees.
	Volumes string
	Kernel  string // uncompressed kernel image
	Binary  string // firecracker executable
	// Jail is the command that enters the jail, normally the kekkai executable followed
	// by "jail". Empty runs Firecracker unconfined, with that user's view of the host.
	Jail []string
	// Services are what the operator offers to sandboxes: name to host:port.
	Services map[string]string
	// Scope puts each VM in a systemd scope with resource limits: "user" (the user's own
	// systemd, no root needed), "system", or "" for none.
	Scope string
}

type Host struct{ cfg Config }

const (
	guestPort  = 9000
	egressPort = 1080 // the guest agent dials this vsock port; see internal/guest
	sharePort  = 1081 // and the guest's init this one, once per mounted share
	bootArgs   = "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=1 random.trust_cpu=on root=/dev/vda init=/sbin/kekkai-guest"
	// What a VM's scope may hold beyond the guest's memory: the monitor itself.
	overheadMiB = 128
)

// bootTimeout bounds launching and configuring the VMM; a guest that then fails to answer is
// the application's concern.
const bootTimeout = 10 * time.Second

func New(cfg Config) (*Host, error) {
	// Firecracker runs with the sandbox directory as its working directory, so every path it
	// is handed must be absolute.
	var err error
	for _, path := range []*string{&cfg.Root, &cfg.Images, &cfg.Kernel} {
		if *path, err = filepath.Abs(*path); err != nil {
			return nil, err
		}
	}
	if cfg.Binary, err = exec.LookPath(cfg.Binary); err != nil {
		return nil, fmt.Errorf("firecracker: %w", err)
	}
	if cfg.Binary, err = filepath.Abs(cfg.Binary); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Root, 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(cfg.Kernel); err != nil {
		return nil, fmt.Errorf("kernel: %w", err)
	}
	return &Host{cfg: cfg}, nil
}

// Check tries the confinement this host is configured for. Confinement that cannot be set up
// is an error when the host is configured, never a silent downgrade later.
func (h *Host) Check() error {
	cfg := h.cfg
	if cfg.Scope != "" {
		if out, err := exec.Command("systemd-run", append(scopeArgs(cfg.Scope), "--", "true")...).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot create a systemd %s scope (%s); fix it or turn the limits off", cfg.Scope, bytes.TrimSpace(out))
		}
	}
	if len(cfg.Jail) > 0 {
		if out, err := exec.Command("unshare", append(unshareArgs, "true")...).CombinedOutput(); err != nil {
			return fmt.Errorf("cannot create user namespaces (%s); fix it or turn the jail off", bytes.TrimSpace(out))
		}
	}
	return nil
}

var unshareArgs = []string{"--user", "--map-root-user", "--mount", "--net", "--ipc", "--uts", "--"}

func scopeArgs(scope string) []string {
	args := []string{"--scope", "--quiet", "--collect"}
	if scope == "user" {
		args = append(args, "--user")
	}
	return args
}

// command builds the process that becomes Firecracker: systemd-run places it in a scope,
// unshare gives it namespaces, the jail confines it. Each execs the next, so the PID started
// here is Firecracker's.
func (h *Host) command(id core.ID, spec core.Spec) *exec.Cmd {
	dir := h.dir(id)
	argv := []string{h.cfg.Binary, "--api-sock", filepath.Join(dir, "api.sock"), "--id", string(id), "--level", "Error"}
	if len(h.cfg.Jail) > 0 {
		readOnly := ""
		if spec.ReadOnly {
			readOnly = "disk.ext4" // the image itself: the monitor must not be able to write it
		}
		argv = append(append(append([]string{"unshare"}, unshareArgs...), h.cfg.Jail...),
			dir, h.cfg.Binary, h.cfg.Kernel, readOnly, "--api-sock", jail.Run+"/api.sock", "--id", string(id), "--level", "Error")
	}
	if h.cfg.Scope != "" {
		limits := []string{
			fmt.Sprintf("--property=MemoryMax=%dM", spec.MemMiB+overheadMiB), "--property=MemorySwapMax=0",
			fmt.Sprintf("--property=CPUQuota=%d%%", spec.VCPUs*100), "--property=TasksMax=64", "--",
		}
		argv = append(append(append([]string{"systemd-run"}, scopeArgs(h.cfg.Scope)...), limits...), argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = dir
	return cmd
}

// inside translates a path in the sandbox's directory to what Firecracker sees.
func (h *Host) inside(id core.ID, name string) string {
	if len(h.cfg.Jail) > 0 {
		return jail.Run + "/" + name
	}
	return filepath.Join(h.dir(id), name)
}

func (h *Host) kernel() string {
	if len(h.cfg.Jail) > 0 {
		return jail.Kernel
	}
	return h.cfg.Kernel
}

// ListenEgress opens the sandbox's way out on the socket Firecracker connects to when the
// guest dials the host, and returns the function that serves it until the process ends. The
// sandbox's supervisor calls it. A sandbox with neither an egress list nor services has no way
// out, and serve is nil.
func (h *Host) ListenEgress(id core.ID, spec core.Spec) (serve func(), err error) {
	if spec.Egress == "" && spec.Services == "" {
		return nil, nil
	}
	path := filepath.Join(h.dir(id), fmt.Sprintf("vs.sock_%d", egressPort))
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("egress proxy: %w", err)
	}
	// A supervisor of an earlier boot may end after its successor has taken the path over.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	proxy := &egress.Proxy{
		Caller: string(id),
		Allow:  func(host string) bool { return core.AllowHost(spec.Egress, host) },
		Public: core.PublicAddr,
		Service: func(host string) (string, bool) {
			name, granted := core.GrantedService(spec.Services, host)
			address, offered := h.cfg.Services[name]
			return address, granted && offered
		},
	}
	return func() { proxy.Serve(l) }, nil
}

// ListenShares opens the socket Firecracker connects to when the guest dials the host's share
// port, for the sandbox's supervisor to serve its shares on. A sandbox without shares has no
// such socket, and the listener is nil.
func (h *Host) ListenShares(id core.ID, spec core.Spec) (net.Listener, error) {
	if spec.Shares == "" {
		return nil, nil
	}
	path := filepath.Join(h.dir(id), fmt.Sprintf("vs.sock_%d", sharePort))
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("shares: %w", err)
	}
	// A supervisor of an earlier boot may end after its successor has taken the path over.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	return l, nil
}

func (h *Host) dir(id core.ID) string  { return filepath.Join(h.cfg.Root, string(id)) }
func (h *Host) disk(id core.ID) string { return filepath.Join(h.dir(id), "disk.ext4") }

// Make gives the sandbox its root disk. A read-only sandbox gets the image itself, as a hard
// link (the images are on the file system of Root, as the volumes are). Any other gets a clone:
// on a file system with reflinks (xfs, btrfs) it shares blocks with the image and takes no
// time; elsewhere it is a sparse copy.
func (h *Host) Make(ctx context.Context, id core.ID, spec core.Spec) error {
	source := filepath.Join(h.cfg.Images, spec.Image, "rootfs.ext4")
	if _, err := os.Stat(source); err != nil {
		return fmt.Errorf("%w: image %q is not installed", core.ErrInvalid, spec.Image)
	}
	if err := os.MkdirAll(h.dir(id), 0o700); err != nil {
		return err
	}
	tmp := h.disk(id) + ".tmp"
	_ = os.Remove(tmp)
	if spec.ReadOnly {
		if err := os.Link(source, tmp); err != nil {
			return fmt.Errorf("link image: %w", err)
		}
		return os.Rename(tmp, h.disk(id))
	}
	if err := copyFile(ctx, source, tmp); err != nil {
		return fmt.Errorf("clone image: %w", err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.disk(id))
}

func copyFile(ctx context.Context, from, to string) error {
	if out, err := exec.CommandContext(ctx, "cp", "--reflink=auto", "--sparse=always", from, to).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (h *Host) volume(name string) string { return filepath.Join(h.cfg.Volumes, name+".ext4") }

// ExportVolume copies the volume's file under another name and renames it into place, so a
// file that exists is a whole copy.
func (h *Host) ExportVolume(ctx context.Context, volume, file string) error {
	if _, err := os.Stat(h.volume(volume)); err != nil {
		return fmt.Errorf("%w: no volume %q", core.ErrNotFound, volume)
	}
	if _, err := os.Lstat(file); err == nil {
		return fmt.Errorf("%w: %s exists", core.ErrInvalid, file)
	}
	tmp := file + ".tmp"
	_ = os.Remove(tmp)
	err := copyFile(ctx, h.volume(volume), tmp)
	if err == nil {
		err = settle(tmp, file)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("copy volume: %w", err)
	}
	return nil
}

// RemoveVolume unlinks the volume. A stopped sandbox that had it still links the old file, as
// after an import: its blocks are freed when that sandbox next boots or is destroyed.
func (h *Host) RemoveVolume(_ context.Context, volume string) error {
	if err := os.Remove(h.volume(volume)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ImportVolume puts a copy of the file in the volume's place. A sandbox directory may still
// link the old file; the next boot links the new one.
func (h *Host) ImportVolume(ctx context.Context, volume, file string) error {
	if err := os.MkdirAll(h.cfg.Volumes, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(file); err != nil {
		return fmt.Errorf("%w: %s is not there", core.ErrInvalid, file)
	}
	tmp := h.volume(volume) + ".tmp"
	_ = os.Remove(tmp)
	err := copyFile(ctx, file, tmp)
	if err == nil {
		err = os.Chmod(tmp, 0o600)
	}
	if err == nil {
		err = settle(tmp, h.volume(volume))
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("copy volume: %w", err)
	}
	return nil
}

// settle renames a finished copy into place so that it survives a power cut: a caller told
// that the copy is there may delete what it was copied from.
func settle(tmp, final string) error {
	if err := flush(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	return flush(filepath.Dir(final))
}

func flush(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

func (h *Host) Remove(_ context.Context, id core.ID) error { return os.RemoveAll(h.dir(id)) }

func (h *Host) Exists(id core.ID) (bool, error) {
	_, err := os.Stat(h.disk(id))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// api sends one request to the VM's Firecracker.
func (h *Host) api(ctx context.Context, id core.ID, method, path string, body any) error {
	socket := filepath.Join(h.dir(id), "api.sock")
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	encoded, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, method, "http://firecracker"+path, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker %s: %w", path, err)
	}
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("firecracker %s: %s", path, bytes.TrimSpace(answer))
	}
	return nil
}

// attach puts the sandbox's volume in its directory, making the volume first if this is its
// first use. The core lets one sandbox at a time have a volume.
func (h *Host) attach(ctx context.Context, id core.ID, spec core.Spec) error {
	if err := os.MkdirAll(h.cfg.Volumes, 0o700); err != nil {
		return err
	}
	volume := h.volume(spec.Volume)
	if _, err := os.Stat(volume); err != nil {
		tmp := volume + ".tmp"
		_ = os.Remove(tmp)
		file, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		err = file.Truncate(int64(spec.VolumeMiB) << 20)
		_ = file.Close()
		if err != nil {
			return err
		}
		if out, err := exec.CommandContext(ctx, "mkfs.ext4", "-q", "-F", "-m", "0", tmp).CombinedOutput(); err != nil {
			return fmt.Errorf("make volume: %w: %s", err, bytes.TrimSpace(out))
		}
		if err := os.Rename(tmp, volume); err != nil {
			return err
		}
	}
	link := filepath.Join(h.dir(id), "data.ext4")
	_ = os.Remove(link)
	return os.Link(volume, link)
}

// launch starts a Firecracker for the sandbox and hands it to setup, which either configures
// and boots a VM or loads one from saved memory. A launch that fails leaves no process.
func (h *Host) launch(ctx context.Context, id core.ID, run int, spec core.Spec, freshLog bool, setup func(ctx context.Context) error) error {
	dir := h.dir(id)
	api, vs := filepath.Join(dir, "api.sock"), filepath.Join(dir, "vs.sock")
	for _, stale := range []string{api, vs, vs + fmt.Sprintf("_%d", guestPort), vs + fmt.Sprintf("_%d", egressPort), vs + fmt.Sprintf("_%d", sharePort)} {
		_ = os.Remove(stale)
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	if freshLog {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	log, err := os.OpenFile(filepath.Join(dir, "console.log"), flags, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	cmd := h.command(id, spec)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlives the command that started it
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	mark := filepath.Join(dir, "vm.json")
	if err := procid.Write(mark, cmd.Process.Pid, run); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, bootTimeout)
	defer cancel()
	err = func() error {
		for {
			if _, err := os.Stat(api); err == nil {
				return setup(ctx)
			}
			if _, alive := procid.Read(mark); !alive {
				return errors.New("firecracker exited before opening its API socket")
			}
			select {
			case <-ctx.Done():
				return errors.New("firecracker did not open its API socket")
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	if err != nil {
		_ = procid.Kill(mark, 5*time.Second)
		return fmt.Errorf("%w; console: %s", err, tail(filepath.Join(dir, "console.log")))
	}
	return nil
}

// tail returns the end of a log file on one line, for error messages.
func tail(path string) string {
	data, _ := os.ReadFile(path)
	if len(data) > 400 {
		data = data[len(data)-400:]
	}
	return strings.Join(strings.Fields(string(data)), " ")
}

func (h *Host) Boot(ctx context.Context, id core.ID, run int, spec core.Spec, slot int) error {
	args := bootArgs + " rw"
	if spec.ReadOnly {
		args = bootArgs + " ro"
	}
	if spec.Egress != "" || spec.Services != "" {
		args += " kekkai.egress=1"
	}
	if spec.Shares != "" { // normalized: names and modes only, nothing a command line would split
		args += " kekkai.shares=" + spec.Shares
	}
	type step struct {
		path string
		body any
	}
	var volume []step
	if spec.Volume != "" {
		if err := h.attach(ctx, id, spec); err != nil {
			return err
		}
		args += " kekkai.volume=1"
		volume = []step{{"/drives/data", map[string]any{"drive_id": "data", "path_on_host": h.inside(id, "data.ext4"), "is_root_device": false, "is_read_only": false}}}
	}
	steps := append([]step{
		{"/machine-config", map[string]any{"vcpu_count": spec.VCPUs, "mem_size_mib": spec.MemMiB, "smt": false}},
		{"/boot-source", map[string]any{"kernel_image_path": h.kernel(), "boot_args": args}},
		{"/drives/rootfs", map[string]any{"drive_id": "rootfs", "path_on_host": h.inside(id, "disk.ext4"), "is_root_device": true, "is_read_only": spec.ReadOnly}},
	}, volume...)
	steps = append(steps,
		// CIDs 0-2 are reserved; each slot gets its own.
		step{"/vsock", map[string]any{"guest_cid": slot + 3, "uds_path": h.inside(id, "vs.sock")}},
		step{"/actions", map[string]any{"action_type": "InstanceStart"}},
	)
	return h.launch(ctx, id, run, spec, true, func(ctx context.Context) error {
		for _, step := range steps {
			if err := h.api(ctx, id, "PUT", step.path, step.body); err != nil {
				return err
			}
		}
		return nil
	})
}

// Saved memory lives in <sandbox>/snap: the VM's state, its memory, and the run it came from.
// It is written under another name and renamed into place, so a snapshot that exists is whole.

// Suspend pauses the VM, saves it, and ends it. If saving fails the VM is set running again,
// or killed if even that fails: it is never left paused.
func (h *Host) Suspend(ctx context.Context, id core.ID) error {
	dir := h.dir(id)
	mark, alive := procid.Read(filepath.Join(dir, "vm.json"))
	if !alive {
		return errors.New("no VM to suspend")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	tmp, final := filepath.Join(dir, "snap.tmp"), filepath.Join(dir, "snap")
	_ = os.RemoveAll(tmp)
	save := func() error {
		if err := os.Mkdir(tmp, 0o700); err != nil {
			return err
		}
		if err := h.Pause(ctx, id); err != nil {
			return err
		}
		if err := h.api(ctx, id, "PUT", "/snapshot/create", map[string]any{
			"snapshot_type": "Full", "snapshot_path": h.inside(id, "snap.tmp/state"), "mem_file_path": h.inside(id, "snap.tmp/mem"),
		}); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, "run"), []byte(strconv.Itoa(mark.Run)), 0o600); err != nil {
			return err
		}
		_ = os.RemoveAll(final)
		return os.Rename(tmp, final)
	}
	if err := save(); err != nil {
		_ = os.RemoveAll(tmp)
		if h.Continue(context.WithoutCancel(ctx), id) != nil {
			_ = h.Halt(ctx, id)
		}
		return err
	}
	return h.Halt(ctx, id)
}

// Resume starts a VM from the saved memory. The snapshot is taken out of place first and
// removed afterwards whatever happens, so the same memory can never be resumed twice.
func (h *Host) Resume(ctx context.Context, id core.ID, run int, spec core.Spec, _ int) error {
	dir := h.dir(id)
	used := filepath.Join(dir, "snap.used")
	_ = os.RemoveAll(used)
	if err := os.Rename(filepath.Join(dir, "snap"), used); err != nil {
		return fmt.Errorf("no saved memory to resume: %w", err)
	}
	// Firecracker maps the memory file; removing its name leaves the mapping intact.
	defer func() { _ = os.RemoveAll(used) }()
	return h.launch(ctx, id, run, spec, false, func(ctx context.Context) error {
		return h.api(ctx, id, "PUT", "/snapshot/load", map[string]any{
			"snapshot_path": h.inside(id, "snap.used/state"),
			"mem_backend":   map[string]any{"backend_type": "File", "backend_path": h.inside(id, "snap.used/mem")},
			"resume_vm":     true,
		})
	})
}

func (h *Host) DropSnapshot(_ context.Context, id core.ID) error {
	for _, name := range []string{"snap", "snap.tmp", "snap.used"} {
		if err := os.RemoveAll(filepath.Join(h.dir(id), name)); err != nil {
			return err
		}
	}
	return nil
}

func (h *Host) Snapshot(id core.ID) (int, error) {
	data, err := os.ReadFile(filepath.Join(h.dir(id), "snap", "run"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

func (h *Host) Halt(_ context.Context, id core.ID) error {
	return procid.Kill(filepath.Join(h.dir(id), "vm.json"), 5*time.Second)
}

func (h *Host) Alive(id core.ID) (bool, int, error) {
	mark, alive := procid.Read(filepath.Join(h.dir(id), "vm.json"))
	return alive, mark.Run, nil
}

func (h *Host) PID(id core.ID) int {
	if mark, alive := procid.Read(filepath.Join(h.dir(id), "vm.json")); alive {
		return mark.PID
	}
	return 0
}

func (h *Host) Pause(ctx context.Context, id core.ID) error {
	return h.api(ctx, id, "PATCH", "/vm", map[string]any{"state": "Paused"})
}

func (h *Host) Continue(ctx context.Context, id core.ID) error {
	return h.api(ctx, id, "PATCH", "/vm", map[string]any{"state": "Resumed"})
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Dial opens a stream to the guest agent through Firecracker's vsock socket: connect, ask for
// the guest port, and wait for the acknowledgement.
func (h *Host) Dial(ctx context.Context, id core.ID) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", filepath.Join(h.dir(id), "vs.sock"))
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = fmt.Fprintf(conn, "CONNECT %d\n", guestPort); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	reply, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(reply, "OK ") {
		_ = conn.Close()
		return nil, errors.New("guest agent is not listening")
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

// Console reads the sandbox's log: everything its VM printed since the last boot.
func (h *Host) Console(id core.ID, offset int64) ([]byte, error) {
	return logfile.ReadFrom(filepath.Join(h.dir(id), "console.log"), offset, 1<<20)
}
