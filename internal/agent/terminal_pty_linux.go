// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package agent

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// openSystemPTY allocates a Linux pseudo-terminal and starts a shell
// with the slave as its controlling terminal. The returned closer
// owns the master side.
func openSystemPTY() (io.ReadWriteCloser, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	closeMaster := true
	defer func() {
		if closeMaster {
			master.Close()
		}
	}()

	// TIOCSPTLCK takes a pointer to an int; 0 unlocks the slave.
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		return nil, fmt.Errorf("unlock pty: %w", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		return nil, fmt.Errorf("pty number: %w", err)
	}
	slaveName := fmt.Sprintf("/dev/pts/%d", n)
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", slaveName, err)
	}
	defer slave.Close()

	width, height := 80, 24
	if w, h, szErr := term.GetSize(int(os.Stdin.Fd())); szErr == nil && w > 0 && h > 0 {
		width, height = w, h
	}
	_ = unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Row: uint16(height),
		Col: uint16(width),
	})

	cmd := shellCommand()
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start shell: %w", err)
	}
	closeMaster = false
	return &systemPTY{master: master, cmd: cmd}, nil
}

// systemPTY is the master side of a system pseudo-terminal.
type systemPTY struct {
	master *os.File
	cmd    *exec.Cmd
	once   sync.Once
	err    error
}

func (p *systemPTY) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *systemPTY) Write(b []byte) (int, error) { return p.master.Write(b) }

func (p *systemPTY) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	return unix.IoctlSetWinsize(int(p.master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Row: rows,
		Col: cols,
	})
}

func shellCommand() *exec.Cmd {
	if _, err := os.Stat("/bin/bash"); err == nil {
		return exec.Command("/bin/bash", "-l")
	}
	return exec.Command("/bin/sh")
}

func (p *systemPTY) Close() error {
	p.once.Do(func() {
		p.err = p.master.Close()
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
			_, _ = p.cmd.Process.Wait()
		}
	})
	return p.err
}
