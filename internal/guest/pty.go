//go:build linux || darwin

package guest

import (
	"os"

	"golang.org/x/sys/unix"
)

// onFD runs an ioctl on a file without taking the file away from the runtime's poller, which
// asking for its descriptor outright would do.
func onFD(file *os.File, do func(fd int) error) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var result error
	if err := raw.Control(func(fd uintptr) { result = do(int(fd)) }); err != nil {
		return err
	}
	return result
}

// openPTY makes a terminal: master is the side the agent holds, slave the side the program
// has as its terminal, which is given to the user programs run as.
func openPTY(cfg Config) (master, slave *os.File, err error) {
	if master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0); err != nil {
		return nil, nil, err
	}
	var name string
	if err = onFD(master, func(fd int) error { name, err = unlockPTY(fd); return err }); err == nil {
		slave, err = os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	}
	if err == nil && cfg.UID >= 0 && os.Getuid() == 0 {
		err = os.Chown(name, cfg.UID, cfg.GID) // a program asks for its terminal by name, too
	}
	if err != nil {
		_ = master.Close()
		if slave != nil {
			_ = slave.Close()
		}
		return nil, nil, err
	}
	return master, slave, nil
}

func resizePTY(master *os.File, rows, cols uint16) error {
	return onFD(master, func(fd int) error {
		return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	})
}
