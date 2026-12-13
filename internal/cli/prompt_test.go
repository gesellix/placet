//go:build unix

package cli

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestInterruptibleReturnsOnSIGINT(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	restored := false
	go func() {
		// Give interruptible time to register for the signal.
		time.Sleep(50 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	}()
	_, err := interruptible(func() ([]byte, error) { <-block; return nil, nil }, func() { restored = true })
	if !errors.Is(err, ErrInterrupted) || !restored {
		t.Fatalf("err %v, restored %v", err, restored)
	}
}

func TestInterruptibleReturnsTheRead(t *testing.T) {
	b, err := interruptible(func() ([]byte, error) { return []byte("y\n"), nil }, func() { t.Fatal("restored") })
	if err != nil || string(b) != "y\n" {
		t.Fatalf("%q %v", b, err)
	}
}
