// Package awake keeps the computer from going to sleep while placet waits
// for the jobs of a release (placet deliver). Each system has its own way:
// the system's caffeinate on macOS, SetThreadExecutionState on Windows, and
// a sleep inhibitor of logind or elogind (org.freedesktop.login1, over
// D-Bus) on Linux. Where none is available, Start returns an error and the
// caller goes on without. A closed laptop lid may still put the computer to
// sleep; none of these keep it awake then.
package awake

import (
	"errors"
	"sync"
)

// ErrUnsupported is returned on systems without a way to stay awake.
var ErrUnsupported = errors.New("keeping the computer awake is not supported on this system")

// Start asks the system to stay awake until stop is called. reason says
// why, where the system shows it (logind lists it with
// "systemd-inhibit --list" or "elogind-inhibit --list"). stop may be called
// more than once.
func Start(reason string) (stop func(), err error) {
	release, err := start(reason)
	if err != nil {
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(release) }, nil
}
