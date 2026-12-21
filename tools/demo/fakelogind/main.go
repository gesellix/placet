// Command fakelogind is a stand-in for systemd-logind in the container that
// makes the terminal recordings (tools/demo): it answers
// org.freedesktop.login1.Manager.Inhibit on the system bus, so that placet
// deliver can keep the computer awake there as on a Linux desktop, instead of
// printing a warning into the recording. It inhibits nothing. Never use it
// outside that container.
package main

import (
	"log"
	"os"

	"github.com/godbus/dbus/v5"
)

type manager struct{}

// Inhibit (what, who, why, mode) returns the read end of a pipe, which
// stands for the inhibitor lock that logind would return.
func (manager) Inhibit(_, _, _, _ string) (dbus.UnixFD, *dbus.Error) {
	r, _, err := os.Pipe()
	if err != nil {
		return 0, dbus.MakeFailedError(err)
	}
	return dbus.UnixFD(r.Fd()), nil
}

func main() {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		log.Fatal(err)
	}
	if err := conn.Export(manager{}, "/org/freedesktop/login1", "org.freedesktop.login1.Manager"); err != nil {
		log.Fatal(err)
	}
	if _, err := conn.RequestName("org.freedesktop.login1", dbus.NameFlagDoNotQueue); err != nil {
		log.Fatal(err)
	}
	select {}
}
