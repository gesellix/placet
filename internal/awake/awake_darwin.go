package awake

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

// caffeinate ships with macOS. Its absolute path, so that no other program
// of that name on PATH is started.
const caffeinate = "/usr/bin/caffeinate"

// command keeps the system from idle sleep (-i) until the process pid ends
// (-w), so caffeinate also ends when placet crashes or is killed.
func command(pid int) *exec.Cmd {
	return exec.Command(caffeinate, "-i", "-w", strconv.Itoa(pid))
}

func start(string) (func(), error) {
	cmd := command(os.Getpid())
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", caffeinate, err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	return func() {
		_ = cmd.Process.Kill()
		<-done
	}, nil
}
