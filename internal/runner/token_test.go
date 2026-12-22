package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
	env := &Env{Getenv: func(k string) string { return vars[k] }, HTTP: http.DefaultClient, Out: &bytes.Buffer{}, Sleep: noSleep}
	_, err := requestIDToken(context.Background(), env, "aud")
	if err == nil || strings.Contains(err.Error(), "request-token") {
		t.Fatalf("got %v", err)
	}
}

func noSleep(context.Context, time.Duration) error { return nil }

// tokenEnv answers token requests with the given statuses, then with a
// token of these claims.
func tokenEnv(t *testing.T, claims string, statuses ...int) (*Env, *bytes.Buffer, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls <= len(statuses) {
			w.WriteHeader(statuses[calls-1])
			return
		}
		tok := "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
		_, _ = w.Write([]byte(`{"value": "` + tok + `"}`))
	}))
	t.Cleanup(srv.Close)
	vars := map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": srv.URL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
	out := &bytes.Buffer{}
	return &Env{Getenv: func(k string) string { return vars[k] }, HTTP: srv.Client(), Out: out, ShmDir: t.TempDir(), Sleep: noSleep}, out, &calls
}

func TestRequestIDTokenRetries(t *testing.T) {
	env, out, calls := tokenEnv(t, `{}`, 503, 429)
	if _, err := requestIDToken(context.Background(), env, "aud"); err != nil || *calls != 3 {
		t.Fatalf("%d calls, %v", *calls, err)
	}
	if !strings.Contains(out.String(), "::warning::request the OIDC token: 503") {
		t.Fatalf("not reported: %s", out.String())
	}
	env, _, calls = tokenEnv(t, `{}`, 500, 500, 500, 500, 500)
	if _, err := requestIDToken(context.Background(), env, "aud"); err == nil || *calls != 1+tokenRetries {
		t.Fatalf("%d calls, %v", *calls, err)
	}
	env, _, calls = tokenEnv(t, `{}`, 403)
	if _, err := requestIDToken(context.Background(), env, "aud"); err == nil || *calls != 1 {
		t.Fatalf("%d calls, %v", *calls, err)
	}
}

// A job without an Environment can never be served: it fails at once.
func TestPrepareNeedsAnEnvironment(t *testing.T) {
	env, _, _ := tokenEnv(t, `{"check_run_id": "555"}`)
	if _, err := Prepare(context.Background(), env, []string{"k"}); err == nil || !strings.Contains(err.Error(), "the job has no environment") {
		t.Fatalf("got %v", err)
	}
	env, _, _ = tokenEnv(t, `{"check_run_id": "555", "environment": "release"}`)
	if _, err := Prepare(context.Background(), env, []string{"k"}); err != nil {
		t.Fatal(err)
	}
}

// cleanup without a directory warns when secrets may be left.
func TestCleanupWithoutADirectory(t *testing.T) {
	env, out, _ := tokenEnv(t, `{"check_run_id": "555", "environment": "release"}`)
	if err := Cleanup(env, ""); err != nil || strings.Contains(out.String(), "::warning::") {
		t.Fatalf("%v %s", err, out.String())
	}
	res, err := Prepare(context.Background(), env, []string{"k"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(env, ""); err != nil || !strings.Contains(out.String(), "::warning::cleanup got no directory") || !strings.Contains(out.String(), res.Dir) {
		t.Fatalf("%v %s", err, out.String())
	}
}
