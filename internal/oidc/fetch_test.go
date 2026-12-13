package oidc

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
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
