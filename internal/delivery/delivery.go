// Package delivery defines what travels between a runner and a maintainer
// (spec-v1.md sections 5.3 and 7): the runner's request, published as a
// workflow artifact, and the encrypted payload, published as a git ref.
package delivery

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/secret"
	"github.com/gesellix/placet/internal/signing"
)

// The versions of the formats this placet writes; reading accepts every
// version up to them. The runner and the maintainer may run different placet
// versions, so the maintainer answers in the version the request states
// (see PayloadFormatFor).
//
// Request format 2 says that the runner checks the payload's signature;
// payload format 2 is signed by the delivering maintainer and carries a
// nonce, which acknowledgement format 2 echoes.
const (
	RequestFormat = 2
	PayloadFormat = 2
	AckFormat     = 2
)

// PayloadFormatFor returns the payload format to answer a request with.
func PayloadFormatFor(requestFormat int) int {
	return min(requestFormat, PayloadFormat)
}

const (
	// RequestFile is the file name of the request inside the artifact.
	RequestFile = "placet-request.json"
	// AckFile is the file name of the acknowledgement inside its artifact.
	AckFile = "placet-ack.json"

	payloadMagic = "placet-payload"

	// payloadSignContext separates payload signatures from other signatures
	// made with the same key (vault entries).
	payloadSignContext = "placet delivery payload"

	// maxPayloadSize bounds a decrypted payload.
	maxPayloadSize = 64 << 20
)

// A job is identified by its check run ID, which GitHub puts into the job's
// OIDC token ("check_run_id") and which is unique per job, matrix leg and
// attempt. It ends up in artifact and ref names.
var numberPattern = regexp.MustCompile(`^[0-9]{1,20}$`)

// ValidateCheckRunID checks a check run ID.
func ValidateCheckRunID(id string) error {
	if !numberPattern.MatchString(id) {
		return fmt.Errorf("invalid check run ID %q", id)
	}
	return nil
}

const (
	requestPrefix = "placet-request-"
	ackPrefix     = "placet-ack-"
)

// RequestArtifact is the name of the artifact holding a job's request.
func RequestArtifact(checkRunID string) string { return requestPrefix + checkRunID }

// AckArtifact is the name of the artifact holding a job's acknowledgement.
func AckArtifact(checkRunID string) string { return ackPrefix + checkRunID }

// RequestCheckRunID returns the check run ID of a request artifact name.
func RequestCheckRunID(artifact string) (string, bool) {
	id, ok := strings.CutPrefix(artifact, requestPrefix)
	return id, ok && ValidateCheckRunID(id) == nil
}

// AckCheckRunID returns the check run ID of an acknowledgement artifact name.
func AckCheckRunID(artifact string) (string, bool) {
	id, ok := strings.CutPrefix(artifact, ackPrefix)
	return id, ok && ValidateCheckRunID(id) == nil
}

// PayloadRef is the ref (without "refs/") the payload for a job is
// published at.
func PayloadRef(b Binding) string {
	return fmt.Sprintf("placet/%s-%s-%s", b.RunID, b.RunAttempt, b.CheckRunID)
}

// Request is what a runner publishes: its ephemeral recipient, the OIDC
// token binding that recipient to the run and job, and the secrets it asks
// for. The job is not named here: the token's check_run_id identifies it.
type Request struct {
	Format    int      `json:"format"`
	Recipient string   `json:"recipient"`
	IDToken   string   `json:"id_token"`
	Secrets   []string `json:"secrets"`
}

// Validate checks the request's own consistency; the token is checked
// separately (internal/oidc).
func (r *Request) Validate() error {
	if r.Format < 1 || r.Format > RequestFormat {
		return fmt.Errorf("request format %d, this placet reads up to %d (update placet)", r.Format, RequestFormat)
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
		if err := secret.ValidateName(s); err != nil {
			return err
		}
		if seen[s] {
			return fmt.Errorf("secret %q requested twice", s)
		}
		seen[s] = true
	}
	return nil
}

// checkFormat refuses a newer format by its number, before the strict
// parsing below would only name the first field it does not know.
func checkFormat(data []byte, what string, newest int) error {
	var v struct {
		Format int `json:"format"`
	}
	if err := json.Unmarshal(data, &v); err == nil && v.Format > newest {
		return fmt.Errorf("%s format %d, this placet reads up to %d (update placet)", what, v.Format, newest)
	}
	return nil // anything else is reported by the parser
}

// ParseRequest reads and validates a request.
func ParseRequest(data []byte) (*Request, error) {
	if err := checkFormat(data, "request", RequestFormat); err != nil {
		return nil, err
	}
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

// Ack is what a runner publishes after reading the payload. From format 2
// it echoes the payload's nonce, which only the runner can read: an
// acknowledgement someone else uploads does not count.
type Ack struct {
	Format int `json:"format"`
	Binding
	Nonce string `json:"nonce,omitempty"`
}

// ParseAck reads and checks an acknowledgement.
func ParseAck(data []byte) (*Ack, error) {
	if err := checkFormat(data, "acknowledgement", AckFormat); err != nil {
		return nil, err
	}
	var a Ack
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("parse the acknowledgement: %w", err)
	}
	if a.Format < 1 || a.Format > AckFormat {
		return nil, fmt.Errorf("acknowledgement format %d, this placet reads up to %d (update placet)", a.Format, AckFormat)
	}
	if (a.Format >= 2) != (a.Nonce != "") {
		return nil, fmt.Errorf("acknowledgement format %d with a nonce %t", a.Format, a.Nonce != "")
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return &a, nil
}

// Binding names the job a payload is for.
type Binding struct {
	RunID      string `json:"run_id"`
	RunAttempt string `json:"run_attempt"`
	CheckRunID string `json:"check_run_id"`
}

// Validate checks the binding's fields. They are numbers, and end up in ref
// names and in messages, also when they come from an artifact anyone in the
// run could upload.
func (b Binding) Validate() error {
	if !numberPattern.MatchString(b.RunID) {
		return fmt.Errorf("invalid run ID %q", b.RunID)
	}
	if !numberPattern.MatchString(b.RunAttempt) {
		return fmt.Errorf("invalid run attempt %q", b.RunAttempt)
	}
	return ValidateCheckRunID(b.CheckRunID)
}

// Payload is the plaintext of what a maintainer delivers.
type Payload struct {
	Binding
	// Secrets by name. encoding/json writes []byte as base64.
	Secrets map[string][]byte `json:"secrets"`

	// From format 2. Repository is the repository (owner/name) and
	// Recipient the runner's key the payload was made for; Nonce is random
	// and comes back in the acknowledgement; Signer is the login of the
	// maintainer who signed it.
	Repository string `json:"repository,omitempty"`
	Recipient  string `json:"recipient,omitempty"`
	Nonce      string `json:"nonce,omitempty"`
	Signer     string `json:"signer,omitempty"`
}

type payloadJSON struct {
	Format int `json:"format"`
	Payload
}

// NewNonce returns a random nonce for a payload.
func NewNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Seal encrypts the payload to the runner's recipient, in the given format.
// Format 2 needs a signer; the payload's Repository and Nonce must be set.
//
// The plaintext is a header line and the JSON body; format 2 adds a line
// with the signer's login and the hybrid signature of header and body.
func Seal(p Payload, recipient string, format int, signer *signing.Signer) ([]byte, error) {
	r, err := age.ParseHybridRecipient(recipient)
	if err != nil {
		return nil, fmt.Errorf("the runner's key is not a post-quantum age recipient: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	switch format {
	case 1:
		if signer != nil {
			return nil, errors.New("payload format 1 cannot be signed")
		}
		p.Repository, p.Recipient, p.Nonce, p.Signer = "", "", "", ""
	case 2:
		if signer == nil || signer.Key == nil || signer.Login == "" {
			return nil, errors.New("payload format 2 needs a signer")
		}
		if p.Repository == "" || p.Nonce == "" {
			return nil, errors.New("payload format 2 needs the repository and a nonce")
		}
		p.Recipient = recipient
		p.Signer = signer.Login
	default:
		return nil, fmt.Errorf("cannot write payload format %d", format)
	}
	body, err := json.Marshal(payloadJSON{Format: format, Payload: p})
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	fmt.Fprintf(&plain, "%s %d\n", payloadMagic, format)
	plain.Write(body)
	if format >= 2 {
		sig, err := signer.Key.Sign(payloadSignContext, plain.Bytes())
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&plain, "\n%s %s\n", signer.Login, base64.RawURLEncoding.EncodeToString(sig))
	}
	defer clear(plain.Bytes())

	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain.Bytes()); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if out.Len() > MaxPayload {
		return nil, fmt.Errorf("the encrypted payload has %d bytes, more than the %d a runner accepts: deliver fewer or smaller secrets", out.Len(), MaxPayload)
	}
	return out.Bytes(), nil
}

// MaxPayload is the largest encrypted payload Seal writes. It equals the
// runner's download limit (maxDownload in internal/github), so that a
// payload that is published can also be received.
const MaxPayload = 64 << 20

// Expect is what Open checks a payload against.
type Expect struct {
	Binding Binding
	// Maintainers, when set, makes Open accept only signed payloads (format
	// 2 and later) whose signer is in the list, made for Repository and
	// Recipient. A runner always sets it. Without it, Open reads only format
	// 1, which carries no signature.
	Maintainers signing.Verifier
	Repository  string
	Recipient   string
}

// Open decrypts a payload and checks that it was made for want.
func Open(ciphertext []byte, identity age.Identity, want Expect) (*Payload, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), identity)
	if err != nil {
		return nil, fmt.Errorf("decrypt the payload: %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, maxPayloadSize+1))
	if err != nil {
		return nil, fmt.Errorf("decrypt the payload: %w", err)
	}
	defer clear(plain)
	if len(plain) > maxPayloadSize {
		return nil, errors.New("the payload is too large")
	}
	version, signedPart, body, sigLine, err := splitPayload(plain, want.Maintainers != nil)
	if err != nil {
		return nil, err
	}

	var p payloadJSON
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse the payload: %w", err)
	}
	if dec.More() {
		return nil, errors.New("parse the payload: data after the body")
	}
	if p.Format != version {
		return nil, errors.New("the payload's format fields disagree")
	}
	if version >= 2 {
		if err := checkSigned(&p.Payload, signedPart, sigLine, want); err != nil {
			return nil, err
		}
	}

	if p.Binding != want.Binding {
		return nil, fmt.Errorf("the payload is for run %s attempt %s check run %s, not run %s attempt %s check run %s",
			p.RunID, p.RunAttempt, p.CheckRunID, want.Binding.RunID, want.Binding.RunAttempt, want.Binding.CheckRunID)
	}
	for name := range p.Secrets {
		if err := secret.ValidateName(name); err != nil {
			return nil, err
		}
	}
	// The values are decoded from base64 into their own slices; plain is
	// wiped on return.
	return &p.Payload, nil
}

// splitPayload checks the header and splits a decrypted payload into the
// signed part (header and body), the body and, from format 2, the signature
// line. signed says whether the caller checks signatures, which decides the
// formats it accepts.
func splitPayload(plain []byte, signed bool) (version int, signedPart, body, sigLine []byte, err error) {
	header, rest, ok := bytes.Cut(plain, []byte("\n"))
	if !ok {
		return 0, nil, nil, nil, errors.New("the payload has no header")
	}
	if _, err := fmt.Sscanf(string(header), payloadMagic+" %d", &version); err != nil || string(header) != fmt.Sprintf("%s %d", payloadMagic, version) {
		return 0, nil, nil, nil, errors.New("not a placet payload")
	}
	if version < 1 || version > PayloadFormat {
		return 0, nil, nil, nil, fmt.Errorf("payload format %d, this placet reads up to %d (update placet)", version, PayloadFormat)
	}
	switch {
	case signed && version < 2:
		return 0, nil, nil, nil, fmt.Errorf("the payload is unsigned (format %d); this runner accepts only payloads signed by a maintainer", version)
	case !signed && version >= 2:
		return 0, nil, nil, nil, fmt.Errorf("payload format %d is signed, but no maintainers list was given to check it", version)
	case version < 2:
		return version, nil, rest, nil, nil
	}
	body, sigLine, ok = bytes.Cut(rest, []byte("\n"))
	if !ok || !bytes.HasSuffix(sigLine, []byte("\n")) || bytes.Count(sigLine, []byte("\n")) != 1 {
		return 0, nil, nil, nil, errors.New("the payload has no signature line")
	}
	return version, plain[:len(header)+1+len(body)], body, bytes.TrimSuffix(sigLine, []byte("\n")), nil
}

// checkSigned checks the signature of a format 2 payload and what it was
// made for.
func checkSigned(p *Payload, signedPart, sigLine []byte, want Expect) error {
	login, sigText, ok := strings.Cut(string(sigLine), " ")
	if !ok || login == "" {
		return errors.New("the payload's signature line is malformed")
	}
	if login != p.Signer {
		return fmt.Errorf("the payload names signer %q but is signed by %q", p.Signer, login)
	}
	key, ok := want.Maintainers.SigningKey(login)
	if !ok {
		return fmt.Errorf("the payload is signed by %s, who is not a maintainer with a signing key in the maintainers list of this commit", login)
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		return errors.New("the payload's signature line is malformed")
	}
	if err := key.Verify(payloadSignContext, signedPart, sig); err != nil {
		return fmt.Errorf("the payload's signature by %s: %w", login, err)
	}
	if want.Repository == "" || !strings.EqualFold(p.Repository, want.Repository) {
		return fmt.Errorf("the payload is for repository %q, not %q", p.Repository, want.Repository)
	}
	if want.Recipient == "" || p.Recipient != want.Recipient {
		return errors.New("the payload was made for another runner key")
	}
	if p.Nonce == "" {
		return errors.New("the payload has no nonce")
	}
	return nil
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
