//go:build !linux

package katmgr

import (
	"errors"
	"io"
)

func Run(_ []string, _ string, _, _ io.Writer) error {
	return errors.New("kat manage 仅支持 Linux amd64 + systemd")
}
