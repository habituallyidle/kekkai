package guest

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// unlockPTY makes the master's other side openable and names it.
func unlockPTY(fd int) (string, error) {
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return "", err
	}
	number, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	return "/dev/pts/" + strconv.FormatUint(uint64(number), 10), err
}
