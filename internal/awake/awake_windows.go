package awake

import (
	"fmt"
	"runtime"
	"syscall"
)

var setThreadExecutionState = syscall.NewLazyDLL("kernel32.dll").NewProc("SetThreadExecutionState")

const (
	esContinuous     = 0x80000000
	esSystemRequired = 0x00000001
)

// start sets the execution state of one OS thread, which holds it until
// stop: Windows keeps the request per thread, and a goroutine may move
// between threads, so it stays locked to its thread.
func start(string) (func(), error) {
	if err := setThreadExecutionState.Find(); err != nil {
		return nil, fmt.Errorf("SetThreadExecutionState: %w", err)
	}
	started := make(chan error)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if r, _, err := setThreadExecutionState.Call(esContinuous | esSystemRequired); r == 0 {
			started <- fmt.Errorf("SetThreadExecutionState: %w", err)
			return
		}
		started <- nil
		<-release
		_, _, _ = setThreadExecutionState.Call(esContinuous)
		close(done)
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return func() {
		close(release)
		<-done
	}, nil
}
