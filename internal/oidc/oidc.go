// Package oidc verifies GitHub Actions OIDC ID tokens and the claims that
// bind a runner's ephemeral key to one workflow run (spec-v1.md section 6.3).
//
// Only RS256 is accepted, the algorithm GitHub signs these tokens with.
// The implementation uses the standard library only, so that the whole
// check stays small enough to audit.
package oidc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"path"
	"strings"
	"time"
)

// Issuer is the issuer of GitHub Actions ID tokens.
const Issuer = "https://token.actions.githubusercontent.com"

// AudiencePrefix starts the audience that binds a token to a recipient.
const AudiencePrefix = "placet:"

// Audience returns the audience a runner requests for its recipient:
// "placet:" + hex(sha256(recipient)).
func Audience(recipient string) string {
	sum := sha256.Sum256([]byte(recipient))
	return AudiencePrefix + hex.EncodeToString(sum[:])
}

// Claims are the parts of a GitHub Actions ID token placet uses. GitHub
// sends the numeric IDs as strings.
type Claims struct {
	Issuer         string   `json:"iss"`
	Audience       audience `json:"aud"`
	Subject        string   `json:"sub"`
	ExpiresAt      int64    `json:"exp"`
	IssuedAt       int64    `json:"iat"`
	NotBefore      int64    `json:"nbf"`
	Repository     string   `json:"repository"`
	RepositoryID   string   `json:"repository_id"`
	RunID          string   `json:"run_id"`
	RunAttempt     string   `json:"run_attempt"`
	Environment    string   `json:"environment"`
	Ref            string   `json:"ref"`
	RefType        string   `json:"ref_type"`
	WorkflowRef    string   `json:"workflow_ref"`
	WorkflowSHA    string   `json:"workflow_sha"`
	JobWorkflowRef string   `json:"job_workflow_ref"`
	Actor          string   `json:"actor"`
	EventName      string   `json:"event_name"`
	// CheckRunID identifies the job (and matrix leg and attempt).
	CheckRunID string `json:"check_run_id"`
	// RefProtected is "true" when branch or tag protection covers the ref.
	RefProtected string `json:"ref_protected"`
}

// audience accepts the "aud" claim as a string or an array of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("aud is neither a string nor a list of strings")
	}
	*a = many
	return nil
}

// Has reports whether aud contains want.
func (a audience) Has(want string) bool {
	for _, s := range a {
		if s == want {
			return true
		}
	}
	return false
}

// KeySet holds the RSA public keys of the issuer, by key ID.
type KeySet map[string]*rsa.PublicKey

// ParseJWKS reads a JSON Web Key Set. Keys other than RSA signing keys are
// skipped.
func ParseJWKS(data []byte) (KeySet, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	keys := KeySet{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") || k.Kid == "" {
			continue
		}
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, fmt.Errorf("key %s: modulus: %w", k.Kid, err)
		}
		e, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, fmt.Errorf("key %s: exponent: %w", k.Kid, err)
		}
		exp := new(big.Int).SetBytes(e)
		if !exp.IsInt64() || exp.Int64() < 3 || exp.Int64() > 1<<31-1 {
			return nil, fmt.Errorf("key %s: unsupported exponent", k.Kid)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
		if pub.N.BitLen() < 2048 {
			return nil, fmt.Errorf("key %s: modulus shorter than 2048 bits", k.Kid)
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("the JWKS holds no RSA signing key")
	}
	return keys, nil
}

// Verify checks the token's RS256 signature against keys and returns its
// claims. It checks the issuer, but no other claim: see Check.
func Verify(token string, keys KeySet) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("token algorithm %q, want RS256", header.Alg)
	}
	key, ok := keys[header.Kid]
	if !ok {
		return nil, fmt.Errorf("token signed with unknown key %q", header.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("token signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return nil, errors.New("token signature does not verify")
	}

	c, err := decodeClaims(parts[1])
	if err != nil {
		return nil, err
	}
	if c.Issuer != Issuer {
		return nil, fmt.Errorf("token issuer %q, want %q", c.Issuer, Issuer)
	}
	return c, nil
}

// ReadUnverified returns a token's claims without checking the signature.
// Only for a runner reading its own token, which it got directly from the
// Actions runtime; anyone else must use Verify.
func ReadUnverified(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	return decodeClaims(parts[1])
}

func decodeClaims(segment string) (*Claims, error) {
	payload, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, fmt.Errorf("token claims: %w", err)
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("token claims: %w", err)
	}
	return &c, nil
}

// Expect describes the run a token must belong to.
type Expect struct {
	// Recipient is the runner's published age recipient; the audience must be
	// its hash.
	Recipient    string
	RepositoryID string
	RunID        string
	RunAttempt   string
	Environment  string
	// Workflow is the workflow file, relative to the repository root, for
	// example ".github/workflows/release.yml". Matched against workflow_ref
	// or job_workflow_ref, either of which must be in the token's repository.
	Workflow string
	// RefPatterns are path.Match patterns for the ref, for example
	// "refs/tags/v*". At least one must match.
	RefPatterns []string
	// CheckRunID is the job the request came from.
	CheckRunID string
	// RequireProtectedRef refuses refs without branch or tag protection.
	RequireProtectedRef bool
}

// Leeway is the clock difference tolerated for exp, nbf and iat.
const Leeway = time.Minute

// Check compares the verified claims with what is expected. An expired
// token is accepted only when runActive is true: the caller has confirmed
// through the API that the run and attempt are still in progress (spec-v1.md
// section 6.3).
func Check(c *Claims, want Expect, now time.Time, runActive bool) error {
	problems := append(checkRun(c, want), checkTimes(c, now, runActive)...)
	if len(problems) > 0 {
		return fmt.Errorf("the runner's token does not fit: %s", strings.Join(problems, "; "))
	}
	return nil
}

// checkRun compares the claims that identify the run.
func checkRun(c *Claims, want Expect) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if !c.Audience.Has(Audience(want.Recipient)) {
		add("audience does not match the published key")
	}
	if c.RepositoryID == "" || c.RepositoryID != want.RepositoryID {
		add("repository_id %q, want %q", c.RepositoryID, want.RepositoryID)
	}
	if c.RunID == "" || c.RunID != want.RunID {
		add("run_id %q, want %q", c.RunID, want.RunID)
	}
	if c.RunAttempt == "" || c.RunAttempt != want.RunAttempt {
		add("run_attempt %q, want %q", c.RunAttempt, want.RunAttempt)
	}
	if want.Environment == "" || c.Environment != want.Environment {
		add("environment %q, want %q", c.Environment, want.Environment)
	}
	// One of the refs must be the profile's workflow, in this repository: the
	// run's own workflow, or a reusable one it calls. A reusable workflow
	// from another repository at the same path is not the one meant.
	if want.Workflow == "" || (workflowIn(c.WorkflowRef, c.Repository) != want.Workflow && workflowIn(c.JobWorkflowRef, c.Repository) != want.Workflow) {
		add("workflow %q, want %q in %s", c.JobWorkflowRef, want.Workflow, c.Repository)
	}
	if !refMatches(c.Ref, want.RefPatterns) {
		add("ref %q does not match %v", c.Ref, want.RefPatterns)
	}
	if !refTypeFits(c.Ref, c.RefType) {
		add("ref_type %q does not fit ref %q", c.RefType, c.Ref)
	}
	if c.CheckRunID == "" || c.CheckRunID != want.CheckRunID {
		add("check_run_id %q, want %q", c.CheckRunID, want.CheckRunID)
	}
	if want.RequireProtectedRef && c.RefProtected != "true" {
		add("ref %q is not protected (ref_protected %q)", c.Ref, c.RefProtected)
	}
	return problems
}

// checkTimes checks iat, nbf and exp; an expired token passes while the run
// is active.
func checkTimes(c *Claims, now time.Time, runActive bool) []string {
	var problems []string
	add := func(msg string) { problems = append(problems, msg) }

	if c.IssuedAt != 0 && time.Unix(c.IssuedAt, 0).After(now.Add(Leeway)) {
		add("token issued in the future")
	}
	if c.NotBefore != 0 && time.Unix(c.NotBefore, 0).After(now.Add(Leeway)) {
		add("token not valid yet")
	}
	if c.ExpiresAt == 0 {
		add("token has no expiry")
	} else if now.After(time.Unix(c.ExpiresAt, 0).Add(Leeway)) && !runActive {
		add("token expired and the run is no longer in progress")
	}
	return problems
}

// workflowPath extracts ".github/workflows/x.yml" from
// "owner/repo/.github/workflows/x.yml@refs/...".
// The path ends at the first "@refs/": branch names may contain '@'.
func workflowPath(ref string) string {
	at := strings.Index(ref, "@refs/")
	if at < 0 {
		return ""
	}
	p := ref[:at]
	parts := strings.SplitN(p, "/", 3)
	if len(parts) != 3 {
		return ""
	}
	return parts[2]
}

// workflowIn returns the workflow path of ref if ref belongs to repo
// ("owner/name", compared case-insensitively like GitHub does), else "".
func workflowIn(ref, repo string) string {
	p := workflowPath(ref)
	at := strings.Index(ref, "@refs/")
	if p == "" || repo == "" || at < 0 {
		return ""
	}
	if !strings.EqualFold(strings.TrimSuffix(ref[:at], "/"+p), repo) {
		return ""
	}
	return p
}

func refMatches(ref string, patterns []string) bool {
	if ref == "" {
		return false
	}
	for _, p := range patterns {
		if ok, err := path.Match(p, ref); err == nil && ok {
			return true
		}
	}
	return false
}

func refTypeFits(ref, refType string) bool {
	switch refType {
	case "tag":
		return strings.HasPrefix(ref, "refs/tags/")
	case "branch":
		return strings.HasPrefix(ref, "refs/heads/")
	case "":
		// Pull request refs carry no ref_type; those are not release refs.
		return false
	default:
		return false
	}
}
