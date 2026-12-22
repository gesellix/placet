package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// maxDocumentSize bounds the discovery document and the JWKS.
const maxDocumentSize = 1 << 20

// FetchKeySet loads the issuer's signing keys through its OpenID discovery
// document. The JWKS must be served over HTTPS from the issuer's host.
func FetchKeySet(ctx context.Context, client *http.Client) (KeySet, error) {
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getJSON(ctx, client, Issuer+"/.well-known/openid-configuration", &discovery); err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	if discovery.Issuer != Issuer {
		return nil, fmt.Errorf("OIDC discovery names issuer %q, want %q", discovery.Issuer, Issuer)
	}
	issuerURL, err := url.Parse(Issuer)
	if err != nil {
		return nil, err
	}
	jwksURL, err := url.Parse(discovery.JWKSURI)
	if err != nil || jwksURL.Scheme != "https" || jwksURL.Host != issuerURL.Host {
		return nil, fmt.Errorf("unexpected JWKS location %q", discovery.JWKSURI)
	}
	body, err := get(ctx, client, jwksURL.String())
	if err != nil {
		return nil, fmt.Errorf("JWKS: %w", err)
	}
	return ParseJWKS(body)
}

func getJSON(ctx context.Context, client *http.Client, u string, v any) error {
	body, err := get(ctx, client, u)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

// StatusError is an HTTP answer other than 200.
type StatusError struct {
	URL    string
	Code   int
	Status string
}

func (e *StatusError) Error() string { return fmt.Sprintf("GET %s: %s", e.URL, e.Status) }

// Transient reports whether another attempt may work.
func (e *StatusError) Transient() bool {
	return e.Code >= 500 || e.Code == http.StatusTooManyRequests
}

// retryDelays are the waits before each further attempt of a request.
var retryDelays = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

// get reads a document, and tries again after a server error or a network
// failure.
func get(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		body, err := getOnce(ctx, client, u)
		if err == nil || attempt == len(retryDelays) || !transient(err) {
			return body, err
		}
		t := time.NewTimer(retryDelays[attempt])
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func transient(err error) bool {
	var status *StatusError
	if errors.As(err, &status) {
		return status.Transient()
	}
	var netErr net.Error
	return !errors.Is(err, context.Canceled) && (errors.As(err, &netErr) || errors.Is(err, io.ErrUnexpectedEOF))
}

func getOnce(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{URL: u, Code: resp.StatusCode, Status: resp.Status}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDocumentSize {
		return nil, fmt.Errorf("GET %s: response too large", u)
	}
	return body, nil
}
