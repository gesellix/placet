package github

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
)

// apiTimeout bounds each API request; go-gh has no timeout by default.
const apiTimeout = 30 * time.Second

// Retries of a single call: attempts after the first, the first delay
// (doubled for each further attempt) and the longest delay accepted from a
// Retry-After header.
const (
	retryAttempts = 3
	retryBase     = time.Second
	retryMax      = time.Minute
)

// Transient reports whether an API error is worth retrying: a server
// error, a rate limit, or a network failure. after is how long GitHub asked
// to wait (Retry-After, or until the rate limit resets), zero if it did not
// say.
func Transient(err error) (after time.Duration, ok bool) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, ErrBadArtifact) {
		return 0, false
	}
	var httpErr *api.HTTPError
	if errors.As(err, &httpErr) {
		switch {
		case httpErr.StatusCode >= 500:
			return retryAfter(httpErr.Headers), true
		case httpErr.StatusCode == http.StatusTooManyRequests:
			return retryAfter(httpErr.Headers), true
		case httpErr.StatusCode == http.StatusForbidden &&
			(httpErr.Headers.Get("Retry-After") != "" || httpErr.Headers.Get("X-Ratelimit-Remaining") == "0"):
			// A secondary or primary rate limit; other 403s are final.
			return retryAfter(httpErr.Headers), true
		}
		return 0, false
	}
	// Errors of other clients (the OIDC keys) say so themselves.
	var other interface{ Transient() bool }
	if errors.As(err, &other) {
		return 0, other.Transient()
	}
	var netErr net.Error
	if errors.As(err, &netErr) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded) {
		return 0, true
	}
	return 0, false
}

// retryAfter reads Retry-After (seconds) or, without it, the rate limit
// reset time.
func retryAfter(h http.Header) time.Duration {
	if s := h.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	if h.Get("X-Ratelimit-Remaining") == "0" {
		if n, err := strconv.ParseInt(h.Get("X-Ratelimit-Reset"), 10, 64); err == nil {
			if d := time.Until(time.Unix(n, 0)); d > 0 {
				return d
			}
		}
	}
	return 0
}

// Backoff computes the delays between attempts of a polling loop that keeps
// going through transient errors.
type Backoff struct {
	Base, Max time.Duration
	n         int
}

// Next returns how long to wait after err, and whether err is transient at
// all. Each transient error in a row doubles the delay, up to Max; a
// Retry-After from GitHub counts if it is longer, so the caller has to
// limit the delay to its own deadline.
func (b *Backoff) Next(err error) (time.Duration, bool) {
	after, ok := Transient(err)
	if !ok {
		return 0, false
	}
	d := b.Base << min(b.n, 16)
	b.n++
	if b.Max > 0 && d > b.Max {
		d = b.Max
	}
	if after > d {
		d = after
	}
	return d, true
}

// Reset starts over after a successful call.
func (b *Backoff) Reset() { b.n = 0 }

// retry runs call, and again after a delay while it fails with a transient
// error, at most retryAttempts more times.
func (c *Client) retry(call func() error) error {
	b := Backoff{Base: retryBase, Max: retryMax}
	for attempt := 0; ; attempt++ {
		err := call()
		if err == nil || attempt == retryAttempts {
			return err
		}
		d, ok := b.Next(err)
		if !ok || d > retryMax {
			return err
		}
		if err := c.sleep(d); err != nil {
			return err
		}
	}
}

func (c *Client) sleep(d time.Duration) error {
	if c.sleepFn != nil {
		c.sleepFn(d)
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-c.context().Done():
		return c.context().Err()
	case <-t.C:
		return nil
	}
}

// get is a GET with retries.
func (c *Client) get(path string, resp any) error {
	return c.retry(func() error { return c.rest.DoWithContext(c.context(), http.MethodGet, path, nil, resp) })
}
