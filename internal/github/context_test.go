package github

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Ending the context ends a request that hangs, and is not retried.
func TestWithContextCancelsARequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	c, err := NewClientWithTransport("test", transportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		cancel()
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-time.After(10 * time.Second):
			return nil, errors.New("the request was not canceled")
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.WithContext(ctx).RepoID(testRepo); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("%d calls, %v", calls, err)
	}
}

// Ending the context also ends the wait before a retry.
func TestWithContextCancelsARetryWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, _, _ := newFakeClient(t, map[string][]int{"GET /repos/o/r": {502}})
	c.sleepFn = nil // the real wait, one second
	bound := c.WithContext(ctx)
	time.AfterFunc(10*time.Millisecond, cancel)
	if _, err := bound.RepoID(testRepo); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

// Removing the payload ref is what is left to do after Ctrl-C.
func TestDeleteRefAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	const path = "/repos/o/r/git/refs/placet/1-1-2"
	var got *http.Request
	rest, err := api.NewRESTClient(api.ClientOptions{Host: "github.com", AuthToken: "test", Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		got = r
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Client{rest: rest}).WithContext(ctx).DeleteRef(testRepo, "placet/1-1-2"); err != nil {
		t.Fatal(err)
	}
	if got.Method != http.MethodDelete || got.URL.Path != path {
		t.Fatalf("%s %s", got.Method, got.URL.Path)
	}
}

func TestDeleteRefRetries(t *testing.T) {
	const key = "DELETE /repos/o/r/git/refs/placet/1-1-2"
	for name, tc := range map[string]struct {
		codes []int
		calls int
		ok    bool
	}{
		"after a server error": {[]int{502, 204}, 2, true},
		"gone already":         {[]int{502, 404}, 2, true},
		"not allowed":          {[]int{403}, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			c, ft, _ := newFakeClient(t, map[string][]int{key: tc.codes})
			if err := c.DeleteRef(testRepo, "placet/1-1-2"); (err == nil) != tc.ok || ft.calls[key] != tc.calls {
				t.Fatalf("%d calls, %v", ft.calls[key], err)
			}
		})
	}
}

func TestRefSHA(t *testing.T) {
	const ref = "/repos/o/r/git/ref/placet/1-1-2"
	c := routedClient(t, jsonRoutes{ref: {200, `{"object": {"type": "blob", "sha": "abc"}}`}})
	if sha, err := c.RefSHA(testRepo, "placet/1-1-2"); err != nil || sha != "abc" {
		t.Fatalf("%q %v", sha, err)
	}
	if sha, err := routedClient(t, jsonRoutes{}).RefSHA(testRepo, "placet/1-1-2"); err != nil || sha != "" {
		t.Fatalf("%q %v", sha, err)
	}
}
