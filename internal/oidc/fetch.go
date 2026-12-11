package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

func get(ctx context.Context, client *http.Client, u string) ([]byte, error) {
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
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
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
