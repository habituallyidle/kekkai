//go:build !linux && !darwin

package guest

import (
	"errors"
	"os"
)

func openPTY(Config) (master, slave *os.File, err error) {
	return nil, nil, errors.New("terminals need Linux")
}

func resizePTY(*os.File, uint16, uint16) error { return nil }
