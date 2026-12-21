#!/bin/sh
# Start a system bus with the stand-in logind, then run vhs with the arguments.
set -e
mkdir -p /run/dbus
dbus-daemon --config-file=/etc/placet-demo/dbus-system.conf --fork
fakelogind &
sleep 1
exec vhs "$@"
