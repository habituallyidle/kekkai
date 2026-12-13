package guest

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"
)

func procAttr(cfg Config) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if cfg.UID >= 0 && os.Getuid() == 0 {
		attr.Credential = &syscall.Credential{Uid: uint32(cfg.UID), Gid: uint32(cfg.GID), Groups: []uint32{uint32(cfg.GID)}}
	}
	return attr
}

func setClock(unixNanos int64) error {
	now := unix.NsecToTimespec(unixNanos)
	return unix.ClockSettime(unix.CLOCK_REALTIME, &now)
}

// hostOnly accepts vsock connections from the hypervisor's host and nobody else.
type hostOnly struct{ net.Listener }

func (l hostOnly) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if addr, ok := conn.RemoteAddr().(*vsock.Addr); ok && addr.ContextID == vsock.Host {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// ListenVsock listens on a virtio-vsock port, for the host only.
func ListenVsock(port uint32) (net.Listener, error) {
	l, err := vsock.Listen(port, nil)
	if err != nil {
		return nil, err
	}
	return hostOnly{l}, nil
}

// Forward accepts connections on a loopback address inside the sandbox and carries each to a
// vsock port on the host, where the egress proxy listens. The bytes are not looked at here:
// the host decides.
func Forward(listen string, port uint32) error {
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				host, err := vsock.Dial(vsock.Host, port, nil)
				if err != nil {
					return
				}
				defer func() { _ = host.Close() }()
				go func() { _, _ = io.Copy(host, conn); _ = host.CloseWrite() }()
				_, _ = io.Copy(conn, host)
			}()
		}
	}()
	return nil
}

// Init makes a bare kernel usable, starts the agent as a child, and then only reaps. The
// agent's arguments are asked for once /proc is mounted. When the
// agent exits the VM is reset, which ends it under Firecracker.
// MountVolume mounts the sandbox's volume, the second disk, at /data for the sandbox's user.
func MountVolume() error {
	if err := os.MkdirAll("/data", 0o755); err != nil {
		return err
	}
	if err := unix.Mount("/dev/vdb", "/data", "ext4", unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		return errors.New("mount the volume: " + err.Error())
	}
	return os.Chown("/data", sandboxUID, sandboxUID)
}

func Init(agentArgs func() []string) error {
	mounts := []struct{ source, target, kind string }{
		{"proc", "/proc", "proc"}, {"sysfs", "/sys", "sysfs"}, {"devtmpfs", "/dev", "devtmpfs"},
		{"tmpfs", "/tmp", "tmpfs"}, {"tmpfs", "/run", "tmpfs"},
	}
	for _, m := range mounts {
		_ = os.MkdirAll(m.target, 0o755)
		if err := unix.Mount(m.source, m.target, m.kind, 0, ""); err != nil && !errors.Is(err, unix.EBUSY) {
			return errors.New("mount " + m.target + ": " + err.Error())
		}
	}
	// Terminals (the agent's /terminal). A kernel without them boots all the same. A new one
	// belongs to the group tty (5), as on any Linux: a program that is not root and opens one
	// itself (sshd, as the sandbox's user) need not give it to that group, which it could not.
	if os.MkdirAll("/dev/pts", 0o755) == nil {
		_ = unix.Mount("devpts", "/dev/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "gid=5,ptmxmode=0666,mode=0620")
	}
	_ = unix.Chmod("/tmp", 0o1777) // os.Chmod would drop the sticky bit: it takes only os.ModeSticky
	_ = unix.Sethostname([]byte("kekkai"))
	loopbackUp()
	if os.MkdirAll("/work", 0o755) == nil {
		if cmdline, _ := os.ReadFile("/proc/cmdline"); slices.Contains(strings.Fields(string(cmdline)), "ro") {
			_ = unix.Mount("tmpfs", "/work", "tmpfs", 0, "") // a read-only root: the home is kept in memory
		}
		_ = os.Chown("/work", sandboxUID, sandboxUID)
	}
	agent := exec.Command("/proc/self/exe", agentArgs()...)
	agent.Stdout, agent.Stderr = os.Stdout, os.Stderr
	if err := agent.Start(); err != nil {
		return err
	}
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, 0, nil)
		if err == unix.EINTR {
			continue
		}
		if err != nil || pid == agent.Process.Pid {
			PowerOff()
		}
	}
}

func loopbackUp() {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil || unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr) != nil {
		return
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	_ = unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// PowerOff flushes disks and resets the VM.
func PowerOff() {
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART)
	os.Exit(0)
}
