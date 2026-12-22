package deliver

// Polling GitHub within a deadline, through temporary errors.

import (
	"errors"
	"fmt"
	"time"

	"github.com/gesellix/placet/internal/github"
)

// poller keeps a polling loop going through transient API errors, with a
// growing delay, and remembers the last one for the timeout message.
type poller struct {
	d        *deliverer
	deadline time.Time
	backoff  github.Backoff
	lastErr  error
	rounds   int
}

// pollMax is the longest delay placet chooses itself; a longer one was
// asked for by GitHub (rate limit).
const pollMax = time.Minute

// statusEvery is how many polling rounds pass between checks that the run
// or job is still going.
const statusEvery = 5

// errFinal marks a status check result that ends the wait.
type errFinal struct{ error }

func (e errFinal) Unwrap() error { return e.error }

// checkStillRunning runs check every statusEvery rounds. It returns the
// error of a check that found the run or job ended; API errors are left to
// the next round.
func (d *deliverer) checkStillRunning(p *poller, check func() error) error {
	p.rounds++
	if p.rounds%statusEvery != 0 {
		return nil
	}
	var final errFinal
	if err := check(); errors.As(err, &final) {
		return final.error
	}
	return nil
}

func (d *deliverer) poller(deadline time.Time) *poller {
	return &poller{d: d, deadline: deadline, backoff: github.Backoff{Base: d.opts.Interval, Max: pollMax}}
}

// expired reports whether the deadline has passed. The last attempt is the
// one at the deadline, since next and limit never wait beyond it.
func (p *poller) expired() bool { return !p.d.now().Before(p.deadline) }

// limit shortens a wait to the time left until the deadline.
func (p *poller) limit(wait time.Duration) time.Duration {
	return max(0, min(wait, p.deadline.Sub(p.d.now())))
}

// next returns how long to wait before the next attempt, at most until the
// deadline; a non-transient error is returned as is.
func (p *poller) next(err error) (time.Duration, error) {
	if err == nil {
		p.backoff.Reset()
		p.lastErr = nil
		return p.limit(p.d.opts.Interval), nil
	}
	wait, transient := p.backoff.Next(err)
	if !transient {
		return 0, err
	}
	switch {
	case wait > pollMax:
		wait = p.limit(wait)
		p.d.logf("GitHub API error, retrying in %s: %v", words(wait), err)
	case p.lastErr == nil:
		p.d.logf("GitHub API error, retrying: %v", err)
	}
	p.lastErr = err
	return p.limit(wait), nil
}

func (p *poller) timeout(err error) error {
	if p.lastErr != nil {
		return fmt.Errorf("%w (last error: %w)", err, p.lastErr)
	}
	return err
}
