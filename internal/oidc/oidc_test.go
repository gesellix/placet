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

	cases := map[string]struct{ tok, want string }{
		"not a jwt":         {"abc", "not a JWT"},
		"other signer":      {other.sign(t, header, goodClaims()), "signature does not verify"},
		"tampered claims":   {tampered, "signature does not verify"},
		"alg none":          {s.sign(t, map[string]any{"alg": "none", "kid": "test-key"}, goodClaims()), `algorithm "none"`},
		"alg HS256":         {s.sign(t, map[string]any{"alg": "HS256", "kid": "test-key"}, goodClaims()), `algorithm "HS256"`},
		"unknown kid":       {s.sign(t, map[string]any{"alg": "RS256", "kid": "nope"}, goodClaims()), `unknown key "nope"`},
		"wrong issuer":      {s.sign(t, header, wrongIssuer), `issuer "https://evil.example"`},
		"empty signature":   {parts[0] + "." + parts[1] + ".", "signature does not verify"},
		"garbage signature": {parts[0] + "." + parts[1] + ".!!!", "token signature: illegal base64"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Verify(tc.tok, keys)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %q", err, tc.want)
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
	type mutation = func(c map[string]any, e *Expect)
	cases := map[string]struct {
		mutate mutation
		want   string
	}{
		"other recipient":   {func(_ map[string]any, e *Expect) { e.Recipient = "age1pq1other" }, "audience does not match"},
		"other repository":  {func(c map[string]any, _ *Expect) { c["repository_id"] = "3" }, `repository_id "3", want "2"`},
		"other run":         {func(c map[string]any, _ *Expect) { c["run_id"] = "101" }, `run_id "101", want "100"`},
		"other attempt":     {func(c map[string]any, _ *Expect) { c["run_attempt"] = "2" }, `run_attempt "2", want "1"`},
		"other environment": {func(c map[string]any, _ *Expect) { c["environment"] = "staging" }, `environment "staging", want "release"`},
		"no environment":    {func(c map[string]any, _ *Expect) { delete(c, "environment") }, `environment "", want "release"`},
		"other workflow": {func(c map[string]any, _ *Expect) {
			c["workflow_ref"] = "owner/repo/.github/workflows/ci.yml@refs/tags/v1"
			c["job_workflow_ref"] = c["workflow_ref"]
		}, `workflow "owner/repo/.github/workflows/ci.yml@refs/tags/v1", want ".github/workflows/release.yml" in owner/repo`},
		"reusable workflow of another repository": {func(c map[string]any, _ *Expect) {
			c["workflow_ref"] = "owner/repo/.github/workflows/ci.yml@refs/tags/v1.2.3"
			c["job_workflow_ref"] = "evil/fork/.github/workflows/release.yml@refs/tags/v1.2.3"
		}, `workflow "evil/fork/.github/workflows/release.yml@refs/tags/v1.2.3"`},
		"no repository claim": {func(c map[string]any, _ *Expect) { delete(c, "repository") }, "workflow"},
		"exp beyond leeway":   {func(c map[string]any, _ *Expect) { c["exp"] = now.Add(-Leeway - time.Second).Unix() }, "token expired"},
		"iat beyond leeway":   {func(c map[string]any, _ *Expect) { c["iat"] = now.Add(Leeway + time.Second).Unix() }, "issued in the future"},
		"nbf beyond leeway":   {func(c map[string]any, _ *Expect) { c["nbf"] = now.Add(Leeway + time.Second).Unix() }, "not valid yet"},
		"branch ref": {func(c map[string]any, _ *Expect) { c["ref"] = "refs/heads/main"; c["ref_type"] = "branch" },
			`ref "refs/heads/main" does not match`},
		"ref type mismatch": {func(c map[string]any, _ *Expect) { c["ref_type"] = "branch" }, `ref_type "branch" does not fit`},
		"pull request ref": {func(c map[string]any, _ *Expect) { c["ref"] = "refs/pull/1/merge"; delete(c, "ref_type") },
			`ref "refs/pull/1/merge" does not match`},
		"expired, run ended":  {func(c map[string]any, _ *Expect) { c["exp"] = now.Unix() - 3600 }, "token expired and the run is no longer in progress"},
		"issued in future":    {func(c map[string]any, _ *Expect) { c["iat"] = now.Unix() + 3600 }, "issued in the future"},
		"not yet valid":       {func(c map[string]any, _ *Expect) { c["nbf"] = now.Unix() + 3600 }, "not valid yet"},
		"no expiry":           {func(c map[string]any, _ *Expect) { delete(c, "exp") }, "no expiry"},
		"empty expectation":   {func(_ map[string]any, e *Expect) { e.Environment = "" }, `environment "release", want ""`},
		"audience list wrong": {func(c map[string]any, _ *Expect) { c["aud"] = []string{"x", "y"} }, "audience does not match"},
		"other check run":     {func(c map[string]any, _ *Expect) { c["check_run_id"] = "556" }, `check_run_id "556", want "555"`},
		"no check run":        {func(c map[string]any, _ *Expect) { delete(c, "check_run_id") }, `check_run_id "", want "555"`},
		"empty check run":     {func(c map[string]any, e *Expect) { c["check_run_id"] = ""; e.CheckRunID = "" }, `check_run_id "", want ""`},
		"unprotected ref":     {func(c map[string]any, _ *Expect) { c["ref_protected"] = "false" }, `is not protected (ref_protected "false")`},
		"no ref_protected":    {func(c map[string]any, _ *Expect) { delete(c, "ref_protected") }, `is not protected (ref_protected "")`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			claims, want := goodClaims(), goodExpect()
			tc.mutate(claims, &want)
			c, err := Verify(s.sign(t, header, claims), keys)
			if err != nil {
				t.Fatal(err)
			}
			err = Check(c, want, now, false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %q", err, tc.want)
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

func TestCheckAcceptsWithinLeewayAndOwnReusableWorkflow(t *testing.T) {
	s := newSigner(t)
	keys, _ := ParseJWKS(s.jwks(t))
	for name, mutate := range map[string]func(c map[string]any){
		"exp at leeway": func(c map[string]any) { c["exp"] = now.Add(-Leeway).Unix() },
		"iat at leeway": func(c map[string]any) { c["iat"] = now.Add(Leeway).Unix() },
		"nbf at leeway": func(c map[string]any) { c["nbf"] = now.Add(Leeway).Unix() },
		"reusable workflow of this repository": func(c map[string]any) {
			c["workflow_ref"] = "owner/repo/.github/workflows/ci.yml@refs/tags/v1.2.3"
			c["job_workflow_ref"] = "Owner/Repo/.github/workflows/release.yml@refs/tags/v1.2.3"
		},
		"caller in this repository, reusable elsewhere": func(c map[string]any) {
			c["job_workflow_ref"] = "other/shared/.github/workflows/sign.yml@refs/heads/main"
		},
	} {
		t.Run(name, func(t *testing.T) {
			claims := goodClaims()
			mutate(claims)
			c, err := Verify(s.sign(t, header, claims), keys)
			if err != nil {
				t.Fatal(err)
			}
			if err := Check(c, goodExpect(), now, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}
