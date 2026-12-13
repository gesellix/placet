package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecretNamesValid(t *testing.T) {
	if err := SecretNamesValid([]string{"keystore", "store-password"}); err != nil {
		t.Fatal(err)
	}
	for name, names := range map[string][]string{
		"none":      nil,
		"slash":     {"ok", "a/b"},
		"traversal": {".."},
	} {
		if err := SecretNamesValid(names); err == nil {
			t.Errorf("%s: accepted %q", name, names)
		}
	}
}

func TestRequestIDTokenErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"status":   {http.StatusForbidden, ``, "request the OIDC token: 403 Forbidden"},
		"not json": {http.StatusOK, `<html>`, "read the OIDC token"},
		"empty":    {http.StatusOK, `{"value": ""}`, "the OIDC token response is empty"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "bearer request-token" || r.URL.Query().Get("audience") != "aud" {
					t.Errorf("request %v %v", r.Header, r.URL)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			vars := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": srv.URL + "/token?api-version=2.0", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
			env := &Env{Getenv: func(k string) string { return vars[k] }, HTTP: srv.Client()}
			_, err := requestIDToken(context.Background(), env, "aud")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}

	// The request token must not leak into the error when the URL is bad.
	vars := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": "http://127.0.0.1:1/token", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
	env := &Env{Getenv: func(k string) string { return vars[k] }, HTTP: http.DefaultClient}
	_, err := requestIDToken(context.Background(), env, "aud")
	if err == nil || strings.Contains(err.Error(), "request-token") {
		t.Fatalf("got %v", err)
	}
}
