//go:build !linux

package guest

import (
	"errors"
	"net"
	"os"
	"syscall"
)

func procAttr(Config) *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func setClock(int64) error { return errors.New("not a virtual machine") }

func ListenVsock(uint32) (net.Listener, error) {
	return nil, errors.New("vsock needs Linux")
}

func Forward(string, uint32) error { return errors.New("egress forwarding needs Linux") }

func Init(func() []string) error { return errors.New("init mode needs Linux") }

func PowerOff() { os.Exit(0) }

func MountVolume() error { return errors.New("volumes need Linux") }

func MountShares(map[string]bool) error { return errors.New("shares need Linux") }
