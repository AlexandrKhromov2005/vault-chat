//go:build !linux

package agentconnector

import "os/exec"

func configureProcessCancellation(_ *exec.Cmd) {}
