// Package delivery defines what travels between a runner and a maintainer
// (SPEC.md sections 5.3 and 7): the runner's request, published as a
// workflow artifact, and the encrypted payload, published as a git ref.
package delivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/vault"
)

// FormatVersion is the version of the request and payload formats this
// release-it writes. Reading accepts every version up to it.
const FormatVersion = 1

const (
	// RequestFile is the file name of the request inside the artifact.
	RequestFile = "release-it-request.json"
	// AckFile is the file name of the acknowledgement inside its artifact.
	AckFile = "release-it-ack.json"

	payloadMagic = "release-it-payload"

	// maxPayloadSize bounds a decrypted payload.
	maxPayloadSize = 64 << 20
)

// A job name ends up in artifact and ref names: letters, digits, '_' and
// '-', as GitHub allows for job IDs.
var jobPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

// ValidateJob checks a job name.
func ValidateJob(job string) error {
	if !jobPattern.MatchString(job) {
		return fmt.Errorf("invalid job name %q: letters, digits, '_' and '-' only", job)
	}
	return nil
}

// RequestArtifact is the name of the artifact holding a job's request.
func RequestArtifact(job string) string { return "release-it-request-" + job }

// AckArtifact is the name of the artifact holding a job's acknowledgement.
func AckArtifact(job string) string { return "release-it-ack-" + job }

// PayloadRef is the ref (without "refs/") the payload for a job is
// published at.
func PayloadRef(runID, runAttempt, job string) string {
	return fmt.Sprintf("release-it/%s-%s-%s", runID, runAttempt, job)
}

// Request is what a runner publishes: its ephemeral recipient, the OIDC
// token binding that recipient to the run, and the secrets it asks for.
type Request struct {
	Format    int      `json:"format"`
	Job       string   `json:"job"`
	Recipient string   `json:"recipient"`
	IDToken   string   `json:"id_token"`
	Secrets   []string `json:"secrets"`
}

// Validate checks the request's own consistency; the token is checked
// separately (internal/oidc).
func (r *Request) Validate() error {
	if r.Format < 1 || r.Format > FormatVersion {
		return fmt.Errorf("request format %d, this release-it reads up to %d", r.Format, FormatVersion)
	}
	if err := ValidateJob(r.Job); err != nil {
		return err
	}
	if _, err := age.ParseHybridRecipient(r.Recipient); err != nil {
		return fmt.Errorf("the runner's key is not a post-quantum age recipient: %w", err)
	}
	if r.IDToken == "" {
		return errors.New("the request has no ID token")
	}
	if len(r.Secrets) == 0 {
		return errors.New("the request names no secrets")
	}
	seen := map[string]bool{}
	for _, s := range r.Secrets {
		if err := vault.ValidateName(s); err != nil {
			return err
		}
		if seen[s] {
			return fmt.Errorf("secret %q requested twice", s)
		}
		seen[s] = true
	}
	return nil
}

// ParseRequest reads and validates a request.
func ParseRequest(data []byte) (*Request, error) {
	var r Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("parse request: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Ack is what a runner publishes after reading the payload.
type Ack struct {
	Format     int    `json:"format"`
	RunID      string `json:"run_id"`
	RunAttempt string `json:"run_attempt"`
	Job        string `json:"job"`
}

// Binding names the run a payload is for.
type Binding struct {
	RunID      string `json:"run_id"`
	RunAttempt string `json:"run_attempt"`
	Job        string `json:"job"`
}

// Payload is the plaintext of what a maintainer delivers.
type Payload struct {
	Binding
	// Secrets by name. encoding/json writes []byte as base64.
	Secrets map[string][]byte `json:"secrets"`
}

type payloadJSON struct {
	Format int `json:"format"`
	Payload
}

// Seal encrypts the payload to the runner's recipient.
func Seal(p Payload, recipient string) ([]byte, error) {
	r, err := age.ParseHybridRecipient(recipient)
	if err != nil {
		return nil, fmt.Errorf("the runner's key is not a post-quantum age recipient: %w", err)
	}
	if err := ValidateJob(p.Job); err != nil {
		return nil, err
	}
	body, err := json.Marshal(payloadJSON{Format: FormatVersion, Payload: p})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(w, "%s %d\n", payloadMagic, FormatVersion); err != nil {
		return nil, err
	}
	if _, err := w.Write(body); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Open decrypts a payload and checks that it was made for want.
func Open(ciphertext []byte, identity age.Identity, want Binding) (*Payload, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return nil, fmt.Errorf("decrypt the payload: %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxPayloadSize+1))
	if err != nil {
		return nil, fmt.Errorf("decrypt the payload: %w", err)
	}
	if len(plain) > maxPayloadSize {
		return nil, errors.New("the payload is too large")
	}
	header, body, ok := bytes.Cut(plain, []byte("\n"))
	if !ok {
		return nil, errors.New("the payload has no header")
	}
	var version int
	if _, err := fmt.Sscanf(string(header), payloadMagic+" %d", &version); err != nil {
		return nil, errors.New("not a release-it payload")
	}
	if version < 1 || version > FormatVersion {
		return nil, fmt.Errorf("payload format %d, this release-it reads up to %d", version, FormatVersion)
	}
	var p payloadJSON
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("parse the payload: %w", err)
	}
	if p.Format != version {
		return nil, errors.New("the payload's format fields disagree")
	}
	if p.Binding != want {
		return nil, fmt.Errorf("the payload is for run %s attempt %s job %s, not run %s attempt %s job %s",
			p.RunID, p.RunAttempt, p.Job, want.RunID, want.RunAttempt, want.Job)
	}
	for name := range p.Secrets {
		if err := vault.ValidateName(name); err != nil {
			return nil, err
		}
	}
	return &p.Payload, nil
}

// Names returns the payload's secret names, sorted.
func (p *Payload) Names() []string {
	names := make([]string, 0, len(p.Secrets))
	for n := range p.Secrets {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
