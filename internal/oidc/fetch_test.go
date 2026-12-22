package oidc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// routes answers requests by URL; anything else is a 404.
type routes map[string]struct {
	status int
	body   string
}

func (r routes) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, ok := r[req.URL.String()]
	if !ok {
		resp.status, resp.body = http.StatusNotFound, "not found"
	}
	return &http.Response{StatusCode: resp.status, Status: http.StatusText(resp.status),
		Body: io.NopCloser(strings.NewReader(resp.body)), Request: req}, nil
}

func discovery(issuer, jwks string) string {
	return `{"issuer": "` + issuer + `", "jwks_uri": "` + jwks + `"}`
}

func TestFetchKeySet(t *testing.T) {
	fastRetries(t)
	s := newSigner(t)
	disc := Issuer + "/.well-known/openid-configuration"
	jwksURL := Issuer + "/.well-known/jwks"
	ok := routes{
		disc:    {200, discovery(Issuer, jwksURL)},
		jwksURL: {200, string(s.jwks(t))},
	}
	ks, err := FetchKeySet(context.Background(), &http.Client{Transport: ok})
	if err != nil || len(ks) == 0 {
		t.Fatalf("%v %v", ks, err)
	}

	for name, tc := range map[string]struct {
		r    routes
		want string
	}{
		"discovery status": {routes{}, "OIDC discovery: GET " + disc + ": Not Found"},
		"discovery json":   {routes{disc: {200, "<html>"}}, "OIDC discovery"},
		"issuer":           {routes{disc: {200, discovery("https://evil.example", jwksURL)}}, `names issuer "https://evil.example"`},
		"http jwks":        {routes{disc: {200, discovery(Issuer, "http://token.actions.githubusercontent.com/jwks")}}, "unexpected JWKS location"},
		"other host":       {routes{disc: {200, discovery(Issuer, "https://evil.example/jwks")}}, "unexpected JWKS location"},
		"jwks status":      {routes{disc: {200, discovery(Issuer, jwksURL)}, jwksURL: {500, ""}}, "JWKS: GET"},
		"jwks too large":   {routes{disc: {200, discovery(Issuer, jwksURL)}, jwksURL: {200, strings.Repeat(" ", maxDocumentSize+1)}}, "response too large"},
		"jwks malformed":   {routes{disc: {200, discovery(Issuer, jwksURL)}, jwksURL: {200, `{"keys": "x"}`}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := FetchKeySet(context.Background(), &http.Client{Transport: tc.r})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// fastRetries makes the waits between attempts short.
func fastRetries(t *testing.T) {
	t.Helper()
	old := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { retryDelays = old })
}

type flaky struct {
	http.RoundTripper
	failures int // answers 503 this often first
	calls    int
}

func (f *flaky) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	if f.calls <= f.failures {
		return &http.Response{StatusCode: 503, Status: "503 Service Unavailable", Body: http.NoBody, Request: r}, nil
	}
	return f.RoundTripper.RoundTrip(r)
}

func TestFetchKeySetRetries(t *testing.T) {
	fastRetries(t)
	jwksURL := Issuer + "/.well-known/jwks"
	ok := routes{
		Issuer + "/.well-known/openid-configuration": {200, discovery(Issuer, jwksURL)},
		jwksURL: {200, string(newSigner(t).jwks(t))},
	}
	f := &flaky{RoundTripper: ok, failures: 3}
	if _, err := FetchKeySet(context.Background(), &http.Client{Transport: f}); err != nil || f.calls != 5 {
		t.Fatalf("%d calls, %v", f.calls, err)
	}

	f = &flaky{RoundTripper: ok, failures: 100}
	_, err := FetchKeySet(context.Background(), &http.Client{Transport: f})
	var status *StatusError
	if !errors.As(err, &status) || !status.Transient() || f.calls != 4 {
		t.Fatalf("%d calls, %v", f.calls, err)
	}

	// Other answers are final.
	f = &flaky{RoundTripper: routes{}}
	if _, err := FetchKeySet(context.Background(), &http.Client{Transport: f}); err == nil || f.calls != 1 {
		t.Fatalf("%d calls, %v", f.calls, err)
	}
}
