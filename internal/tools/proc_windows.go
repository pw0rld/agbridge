//go:build windows

package tools

import (
	"os"
	"os/exec"
)

func configureProcGroup(cmd *exec.Cmd) {
	// Windows process signaling falls back to os.Process methods.
}

func killProcGroup(p *os.Process, sigName string) error {
	if p == nil {
		return os.ErrProcessDone
	}
	if sigName == "INT" {
		if err := p.Signal(os.Interrupt); err == nil {
			return nil
		}
	}
	return p.Kill()
}
