package deliver

import (
	"testing"
	"time"
)

func TestWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		50 * time.Millisecond:                     "50ms",
		time.Second:                               "1 second",
		5*time.Second + 300*time.Millisecond:      "5 seconds",
		15 * time.Minute:                          "15 minutes",
		time.Hour:                                 "1 hour",
		2 * time.Hour:                             "2 hours",
		time.Hour + 30*time.Minute:                "1 hour 30 minutes",
		2*time.Hour + time.Minute + 5*time.Second: "2 hours 1 minute 5 seconds",
	} {
		if got := words(d); got != want {
			t.Errorf("words(%v) = %q, want %q", d, got, want)
		}
	}
}
