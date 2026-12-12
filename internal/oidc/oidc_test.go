package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

type signer struct {
	key *rsa.PrivateKey
	kid string
}

func newSigner(t *testing.T) signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return signer{key: k, kid: "test-key"}
}

func (s signer) jwks(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": s.kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(s.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(s.key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (s signer) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(header) + "." + enc(claims)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

const recipient = "age1pq1examplerecipient"

var now = time.Unix(1_800_000_000, 0)

// claims as observed in the spike, adapted to a tag run.
func goodClaims() map[string]any {
	return map[string]any{
		"iss":              Issuer,
		"aud":              Audience(recipient),
		"sub":              "repo:owner@1/repo@2:environment:release",
		"iat":              now.Unix() - 10,
		"nbf":              now.Unix() - 10,
		"exp":              now.Unix() + 290,
		"repository":       "owner/repo",
		"repository_id":    "2",
		"run_id":           "100",
		"run_attempt":      "1",
		"environment":      "release",
		"ref":              "refs/tags/v1.2.3",
		"ref_type":         "tag",
		"workflow_ref":     "owner/repo/.github/workflows/release.yml@refs/tags/v1.2.3",
		"job_workflow_ref": "owner/repo/.github/workflows/release.yml@refs/tags/v1.2.3",
		"workflow_sha":     "abc",
		"check_run_id":     "555",
		"ref_protected":    "true",
	}
}

func goodExpect() Expect {
	return Expect{
		Recipient:    recipient,
		RepositoryID: "2",
		RunID:        "100",
		RunAttempt:   "1",
		Environment:  "release",
		Workflow:     ".github/workflows/release.yml",
		RefPatterns:  []string{"refs/tags/v*"},
		CheckRunID:   "555",
		// Exercised by the good token, which has ref_protected "true".
		RequireProtectedRef: true,
	}
}

var header = map[string]any{"alg": "RS256", "kid": "test-key", "typ": "JWT"}

func TestVerifyAndCheck(t *testing.T) {
	s := newSigner(t)
	keys, err := ParseJWKS(s.jwks(t))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(s.sign(t, header, goodClaims()), keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(c, goodExpect(), now, false); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejects(t *testing.T) {
	s := newSigner(t)
	keys, _ := ParseJWKS(s.jwks(t))
	other := newSigner(t)

	good := s.sign(t, header, goodClaims())
	parts := strings.Split(good, ".")
	tamperedClaims := goodClaims()
	tamperedClaims["run_id"] = "999"
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(mustJSON(t, tamperedClaims)) + "." + parts[2]

	wrongIssuer := goodClaims()
	wrongIssuer["iss"] = "https://evil.example"

	cases := map[string]string{
		"not a jwt":         "abc",
		"other signer":      other.sign(t, header, goodClaims()),
		"tampered claims":   tampered,
		"alg none":          s.sign(t, map[string]any{"alg": "none", "kid": "test-key"}, goodClaims()),
		"alg HS256":         s.sign(t, map[string]any{"alg": "HS256", "kid": "test-key"}, goodClaims()),
		"unknown kid":       s.sign(t, map[string]any{"alg": "RS256", "kid": "nope"}, goodClaims()),
		"wrong issuer":      s.sign(t, header, wrongIssuer),
		"empty signature":   parts[0] + "." + parts[1] + ".",
		"garbage signature": parts[0] + "." + parts[1] + ".!!!",
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(tok, keys); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckRejects(t *testing.T) {
	s := newSigner(t)
	keys, _ := ParseJWKS(s.jwks(t))
	cases := map[string]func(c map[string]any, e *Expect){
		"other recipient":   func(_ map[string]any, e *Expect) { e.Recipient = "age1pq1other" },
		"other repository":  func(c map[string]any, _ *Expect) { c["repository_id"] = "3" },
		"other run":         func(c map[string]any, _ *Expect) { c["run_id"] = "101" },
		"other attempt":     func(c map[string]any, _ *Expect) { c["run_attempt"] = "2" },
		"other environment": func(c map[string]any, _ *Expect) { c["environment"] = "staging" },
		"no environment":    func(c map[string]any, _ *Expect) { delete(c, "environment") },
		"other workflow": func(c map[string]any, _ *Expect) {
			c["workflow_ref"] = "owner/repo/.github/workflows/ci.yml@refs/tags/v1"
			c["job_workflow_ref"] = c["workflow_ref"]
		},
		"branch ref":          func(c map[string]any, _ *Expect) { c["ref"] = "refs/heads/main"; c["ref_type"] = "branch" },
		"ref type mismatch":   func(c map[string]any, _ *Expect) { c["ref_type"] = "branch" },
		"pull request ref":    func(c map[string]any, _ *Expect) { c["ref"] = "refs/pull/1/merge"; delete(c, "ref_type") },
		"expired, run ended":  func(c map[string]any, _ *Expect) { c["exp"] = now.Unix() - 3600 },
		"issued in future":    func(c map[string]any, _ *Expect) { c["iat"] = now.Unix() + 3600 },
		"not yet valid":       func(c map[string]any, _ *Expect) { c["nbf"] = now.Unix() + 3600 },
		"no expiry":           func(c map[string]any, _ *Expect) { delete(c, "exp") },
		"empty expectation":   func(_ map[string]any, e *Expect) { e.Environment = "" },
		"audience list wrong": func(c map[string]any, _ *Expect) { c["aud"] = []string{"x", "y"} },
		"other check run":     func(c map[string]any, _ *Expect) { c["check_run_id"] = "556" },
		"no check run":        func(c map[string]any, _ *Expect) { delete(c, "check_run_id") },
		"empty check run":     func(c map[string]any, e *Expect) { c["check_run_id"] = ""; e.CheckRunID = "" },
		"unprotected ref":     func(c map[string]any, _ *Expect) { c["ref_protected"] = "false" },
		"no ref_protected":    func(c map[string]any, _ *Expect) { delete(c, "ref_protected") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			claims, want := goodClaims(), goodExpect()
			mutate(claims, &want)
			c, err := Verify(s.sign(t, header, claims), keys)
			if err != nil {
				t.Fatal(err)
			}
			if err := Check(c, want, now, false); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestExpiredTokenAcceptedWhileRunActive(t *testing.T) {
	s := newSigner(t)
	keys, _ := ParseJWKS(s.jwks(t))
	claims := goodClaims()
	claims["exp"] = now.Unix() - 600
	c, err := Verify(s.sign(t, header, claims), keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(c, goodExpect(), now, true); err != nil {
		t.Fatalf("expired token of an active run rejected: %v", err)
	}
	if err := Check(c, goodExpect(), now, false); err == nil {
		t.Fatal("expired token of an ended run accepted")
	}
}

func TestAudienceList(t *testing.T) {
	s := newSigner(t)
	keys, _ := ParseJWKS(s.jwks(t))
	claims := goodClaims()
	claims["aud"] = []string{"other", Audience(recipient)}
	c, err := Verify(s.sign(t, header, claims), keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(c, goodExpect(), now, false); err != nil {
		t.Fatal(err)
	}
}

func TestParseJWKSRejectsWeakKeys(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	s := signer{key: k, kid: "weak"}
	if _, err := ParseJWKS(s.jwks(t)); err == nil {
		t.Fatal("accepted a 1024-bit key")
	}
	if _, err := ParseJWKS([]byte(`{"keys":[{"kty":"EC","kid":"x"}]}`)); err == nil {
		t.Fatal("accepted a set without RSA keys")
	}
}

func TestWorkflowPath(t *testing.T) {
	cases := map[string]string{
		"o/r/.github/workflows/release.yml@refs/tags/v1": ".github/workflows/release.yml",
		"o/r/.github/workflows/a.yml@refs/heads/x@y":     ".github/workflows/a.yml",
		"no-at-sign":       "",
		"o/r@refs/heads/x": "",
		"o/r/x.yml@":       "",
		"o/r/x.yml@sha":    "",
	}
	for in, want := range cases {
		if got := workflowPath(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestUnprotectedRefAllowedWhenNotRequired(t *testing.T) {
	s := newSigner(t)
	keys, _ := ParseJWKS(s.jwks(t))
	claims, want := goodClaims(), goodExpect()
	claims["ref_protected"] = "false"
	want.RequireProtectedRef = false
	c, err := Verify(s.sign(t, header, claims), keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(c, want, now, false); err != nil {
		t.Fatal(err)
	}
}

func TestReadUnverified(t *testing.T) {
	s := newSigner(t)
	tok := s.sign(t, header, goodClaims())
	c, err := ReadUnverified(tok)
	if err != nil || c.CheckRunID != "555" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := ReadUnverified("a.b"); err == nil {
		t.Fatal("accepted a non-JWT")
	}
}
