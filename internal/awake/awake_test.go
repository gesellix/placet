package awake

import "testing"

// Start works where the system offers a way, or says why not; stop may be
// called twice. Build machines often have no system bus (Linux containers),
// so an error is only logged.
func TestStartStop(t *testing.T) {
	stop, err := Start("placet test")
	if err != nil {
		t.Logf("not available here: %v", err)
		return
	}
	stop()
	stop()
}
