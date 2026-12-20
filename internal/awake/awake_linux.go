package awake

import (
	"fmt"
	"os"

	"github.com/godbus/dbus/v5"
)

// start takes a sleep inhibitor from org.freedesktop.login1, which
// systemd-logind and elogind both provide: the inhibitor lasts as long as
// its file descriptor is open.
func start(reason string) (func(), error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("connect to the system bus: %w", err)
	}
	var fd dbus.UnixFD
	err = conn.Object("org.freedesktop.login1", "/org/freedesktop/login1").
		Call("org.freedesktop.login1.Manager.Inhibit", 0, "sleep:idle", "placet", reason, "block").
		Store(&fd)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ask logind or elogind to block sleep: %w", err)
	}
	f := os.NewFile(uintptr(fd), "logind inhibitor")
	return func() {
		_ = f.Close()
		_ = conn.Close()
	}, nil
}
