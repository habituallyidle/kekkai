// Package logfile reads a growing log file in pieces.
package logfile

import (
	"errors"
	"io"
	"os"
)

// ReadFrom returns up to limit bytes starting at offset. A missing file, or an offset at or
// past the end, gives no bytes and no error: there is nothing more yet.
func ReadFrom(path string, offset int64, limit int) ([]byte, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data := make([]byte, limit)
	n, err := file.ReadAt(data, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return data[:n], nil
}
