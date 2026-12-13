// Package jail confines a virtual machine monitor without root. The caller starts this
// process in fresh user, mount, network, IPC and UTS namespaces (util-linux unshare does
// that), and Enter then builds a root that holds only what the monitor needs, moves into it,
// gives up every capability, and becomes the monitor.
//
// Inside, the monitor sees:
//
//	/vmm          its own executable, read-only
//	/vmlinux      the guest kernel, read-only
//	/dev/kvm      and /dev/urandom
//	/run          the one sandbox's directory: its disk and its sockets
//
// It has no network interface, cannot see other sandboxes or the host's files, and holds no
// capability even inside its own namespaces.
package jail

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Paths as the jailed monitor sees them.
const (
	Binary = "/vmm"
	Kernel = "/vmlinux"
	Run    = "/run"
)

func step(what string, err error) error {
	if err != nil {
		return fmt.Errorf("jail: %s: %w", what, err)
	}
	return nil
}

// bind mounts source at target. A read-only bind keeps the flags the source's filesystem was
// mounted with: inside a user namespace they are locked and may not be dropped.
func bind(source, target string, readOnly bool) error {
	if err := unix.Mount(source, target, "", unix.MS_BIND, ""); err != nil {
		return step("bind "+source, err)
	}
	if !readOnly {
		return nil
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(target, &fs); err != nil {
		return step("statfs "+target, err)
	}
	flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY)
	for st, ms := range map[int64]uintptr{
		unix.ST_NOSUID: unix.MS_NOSUID, unix.ST_NODEV: unix.MS_NODEV, unix.ST_NOEXEC: unix.MS_NOEXEC,
		unix.ST_NOATIME: unix.MS_NOATIME, unix.ST_NODIRATIME: unix.MS_NODIRATIME, unix.ST_RELATIME: unix.MS_RELATIME,
	} {
		if fs.Flags&st != 0 {
			flags |= ms
		}
	}
	return step("make "+target+" read-only", unix.Mount("", target, "", flags, ""))
}

// Enter never returns on success: the process becomes binary, run with args, inside the jail.
// dir is the sandbox's directory; binary and kernel are host paths. readOnly names files in dir
// the monitor may not write: a root disk that is the image itself, shared with other sandboxes.
func Enter(dir, binary, kernel string, readOnly []string, args []string) error {
	root := filepath.Join(dir, ".jail")
	if err := step("make mounts private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return step("mkdir", err)
	}
	if err := step("mount root", unix.Mount("tmpfs", root, "tmpfs", unix.MS_NOSUID, "size=64k,mode=755")); err != nil {
		return err
	}
	for _, sub := range []string{"dev", "run", ".old"} {
		if err := os.Mkdir(filepath.Join(root, sub), 0o755); err != nil {
			return step("mkdir", err)
		}
	}
	files := []struct {
		source, target string
		readOnly       bool
	}{
		{binary, Binary, true}, {kernel, Kernel, true},
		{"/dev/kvm", "/dev/kvm", false}, {"/dev/urandom", "/dev/urandom", false},
	}
	for _, f := range files {
		target := filepath.Join(root, f.target)
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			return step("mount point", err)
		}
		if err := bind(f.source, target, f.readOnly); err != nil {
			return err
		}
	}
	if err := bind(dir, filepath.Join(root, "run"), false); err != nil {
		return err
	}
	for _, name := range readOnly {
		file := filepath.Join(root, "run", filepath.Base(name))
		if err := bind(file, file, true); err != nil {
			return err
		}
	}
	if err := step("pivot_root", unix.PivotRoot(root, filepath.Join(root, ".old"))); err != nil {
		return err
	}
	if err := step("chdir", os.Chdir("/")); err != nil {
		return err
	}
	if err := step("detach the host's files", unix.Unmount("/.old", unix.MNT_DETACH)); err != nil {
		return err
	}
	_ = os.Remove("/.old")
	if err := step("make root read-only", unix.Mount("", "/", "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID, "")); err != nil {
		return err
	}
	// With an empty bounding set, the exec below leaves the monitor with no capability at all,
	// although it is root in its user namespace.
	for capability := uintptr(0); capability <= 63; capability++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, capability, 0, 0, 0); err != nil && err != unix.EINVAL {
			return step("drop capability", err)
		}
	}
	if err := step("no new privileges", unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)); err != nil {
		return err
	}
	if err := step("chdir", os.Chdir(Run)); err != nil {
		return err
	}
	return step("exec", unix.Exec(Binary, append([]string{Binary}, args...), []string{}))
}
