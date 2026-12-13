package github

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
)

func httpErr(status int, headers map[string]string) error {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &api.HTTPError{StatusCode: status, Headers: h}
}

func TestTransient(t *testing.T) {
	reset := strconv.FormatInt(time.Now().Add(90*time.Second).Unix(), 10)
	cases := []struct {
		name  string
		err   error
		ok    bool
		after time.Duration // at least
	}{
		{"server error", httpErr(502, nil), true, 0},
		{"server error with Retry-After", httpErr(503, map[string]string{"Retry-After": "7"}), true, 7 * time.Second},
		{"too many requests", httpErr(429, map[string]string{"Retry-After": "3"}), true, 3 * time.Second},
		{"secondary rate limit", httpErr(403, map[string]string{"Retry-After": "60"}), true, time.Minute},
		{"primary rate limit", httpErr(403, map[string]string{"X-Ratelimit-Remaining": "0", "X-Ratelimit-Reset": reset}), true, 80 * time.Second},
		{"forbidden", httpErr(403, nil), false, 0},
		{"not found", httpErr(404, nil), false, 0},
		{"unprocessable", httpErr(422, nil), false, 0},
		{"network", fmt.Errorf("get: %w", &net.OpError{Op: "dial", Err: errors.New("refused")}), true, 0},
		{"cut off", io.ErrUnexpectedEOF, true, 0},
		{"other", errors.New("parse"), false, 0},
		{"nil", nil, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			after, ok := Transient(tc.err)
			if ok != tc.ok || after < tc.after {
				t.Fatalf("got %v, %v", after, ok)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	b := Backoff{Base: time.Second, Max: 4 * time.Second}
	var got []time.Duration
	for range 4 {
		d, ok := b.Next(httpErr(502, nil))
		if !ok {
			t.Fatal("502 not transient")
		}
		got = append(got, d)
	}
	if fmt.Sprint(got) != "[1s 2s 4s 4s]" {
		t.Fatal(got)
	}
	if d, _ := b.Next(httpErr(429, map[string]string{"Retry-After": "30"})); d != 30*time.Second {
		t.Fatalf("Retry-After ignored: %v", d)
	}
	b.Reset()
	if d, _ := b.Next(httpErr(502, nil)); d != time.Second {
		t.Fatalf("not reset: %v", d)
	}
	if _, ok := b.Next(httpErr(404, nil)); ok {
		t.Fatal("404 is final")
	}
}

// fakeTransport answers API requests from a list of responses per path.
type fakeTransport struct {
	mu        sync.Mutex
	responses map[string][]int // status codes, in order; the last repeats
	calls     map[string]int
}

func (f *fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := r.Method + " " + r.URL.Path
	codes := f.responses[key]
	if len(codes) == 0 {
		return nil, fmt.Errorf("unexpected request %s", key)
	}
	n := f.calls[key]
	f.calls[key]++
	code := codes[min(n, len(codes)-1)]
	body := `{"id": 42}`
	if code >= 400 {
		body = `{"message": "error"}`
	}
	return &http.Response{
		StatusCode: code,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func newFakeClient(t *testing.T, responses map[string][]int) (*Client, *fakeTransport, *[]time.Duration) {
	t.Helper()
	ft := &fakeTransport{responses: responses, calls: map[string]int{}}
	rest, err := api.NewRESTClient(api.ClientOptions{Host: "github.com", AuthToken: "test", Transport: ft})
	if err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	return &Client{rest: rest, sleepFn: func(d time.Duration) { slept = append(slept, d) }}, ft, &slept
}

var testRepo = Repo{Owner: "o", Name: "r"}

func TestClientRetriesTransientErrors(t *testing.T) {
	c, ft, slept := newFakeClient(t, map[string][]int{"GET /repos/o/r": {502, 503, 200}})
	id, err := c.RepoID(testRepo)
	if err != nil || id != "42" {
		t.Fatalf("%q %v", id, err)
	}
	if ft.calls["GET /repos/o/r"] != 3 || fmt.Sprint(*slept) != "[1s 2s]" {
		t.Fatalf("calls %v, slept %v", ft.calls, *slept)
	}
}

func TestClientGivesUpAfterRetries(t *testing.T) {
	c, ft, _ := newFakeClient(t, map[string][]int{"GET /repos/o/r": {502}})
	_, err := c.RepoID(testRepo)
	var httpErr *api.HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != 502 {
		t.Fatalf("got %v", err)
	}
	if ft.calls["GET /repos/o/r"] != 1+retryAttempts {
		t.Fatalf("calls %v", ft.calls)
	}
}

func TestClientDoesNotRetryFinalErrors(t *testing.T) {
	c, ft, _ := newFakeClient(t, map[string][]int{
		"GET /repos/o/r":                          {404},
		"POST /repos/o/r/git/refs":                {502},
		"DELETE /repos/o/r/git/refs/placet/1-1-2": {502},
	})
	if _, err := c.RepoID(testRepo); err == nil {
		t.Fatal("404 accepted")
	}
	// Creating and deleting refs are not retried: after an unclear failure
	// a retry could report a misleading conflict.
	_ = c.CreateRef(testRepo, "placet/1-1-2", "abc")
	_ = c.DeleteRef(testRepo, "placet/1-1-2")
	for k, n := range ft.calls {
		if n != 1 {
			t.Errorf("%s called %d times", k, n)
		}
	}
}

func TestRefBlobNotFoundIsNotAnError(t *testing.T) {
	c, ft, _ := newFakeClient(t, map[string][]int{"GET /repos/o/r/git/ref/placet/1-1-2": {404}})
	data, found, err := c.RefBlob(testRepo, "placet/1-1-2")
	if err != nil || found || data != nil {
		t.Fatalf("%v %v %v", data, found, err)
	}
	if ft.calls["GET /repos/o/r/git/ref/placet/1-1-2"] != 1 {
		t.Fatal("retried a 404")
	}
}
