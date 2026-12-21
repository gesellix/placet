package deliver

import (
	"fmt"
	"strings"
	"time"
)

// words writes a duration for people: "30 minutes", "1 hour 30 minutes",
// "5 seconds". Parts below a second are dropped; a duration under a second
// keeps Go's form ("50ms").
func words(d time.Duration) string {
	if d < time.Second {
		return d.String()
	}
	var parts []string
	for _, u := range []struct {
		size time.Duration
		name string
	}{{time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
		n := d / u.size
		d -= n * u.size
		switch {
		case n == 1:
			parts = append(parts, "1 "+u.name)
		case n > 1:
			parts = append(parts, fmt.Sprintf("%d %ss", n, u.name))
		}
	}
	return strings.Join(parts, " ")
}
