// Package runner implements the runner side of a delivery (spec-v1.md sections
// 5.3, 7 and 8): prepare (key, OIDC token, request), wait (payload,
// secrets, acknowledgement) and cleanup. The composite action runs prepare,
// uploads the request with actions/upload-artifact, runs wait, and uploads
// the acknowledgement.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/delivery"
	"github.com/gesellix/release-it/internal/oidc"
	"github.com/gesellix/release-it/internal/vault"
)

const (
	marker       = ".release-it-receive"
	identityFile = "identity"
	dirPrefix    = "release-it-"
)

// GitHub is the part of the GitHub API the runner needs.
type GitHub interface {
	RefBlob(ref string) (data []byte, found bool, err error)
}

// Env carries the runner's environment, replaceable in tests.
type Env struct {
	Getenv func(string) string
	HTTP   *http.Client
	GitHub func() (GitHub, error)
	Out    io.Writer // the step's stdout: logs and workflow commands
	Now    func() time.Time
	Sleep  func(context.Context, time.Duration) error
	// ShmDir is memory-backed storage; empty means /dev/shm.
	ShmDir string
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) sleep(ctx context.Context, d time.Duration) error {
	if e.Sleep != nil {
		return e.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (e *Env) logf(format string, args ...any) {
	fmt.Fprintf(e.Out, format+"\n", args...)
}

// baseDir picks memory-backed storage for the key and the secrets:
// /dev/shm on Linux, otherwise RUNNER_TEMP (spec-v1.md section 8; macOS is
// still open).
func (e *Env) baseDir() (string, error) {
	shm := e.ShmDir
	if shm == "" {
		shm = "/dev/shm"
	}
	if fi, err := os.Stat(shm); err == nil && fi.IsDir() {
		return shm, nil
	}
	if tmp := e.Getenv("RUNNER_TEMP"); tmp != "" {
		e.logf("::warning::no memory-backed storage at %s, using RUNNER_TEMP for the secrets", shm)
		return tmp, nil
	}
	return "", fmt.Errorf("neither %s nor RUNNER_TEMP is available", shm)
}

// PrepareResult tells the composite action what to upload.
type PrepareResult struct {
	Dir        string // the work directory, passed to wait and cleanup
	RequestDir string // upload this directory as the artifact
	Artifact   string // the artifact name
}

// Prepare creates the ephemeral key, requests the OIDC token bound to it,
// and writes the request.
func Prepare(ctx context.Context, env *Env, secrets []string) (*PrepareResult, error) {
	base, err := env.baseDir()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, dirPrefix)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, marker), nil, 0o600); err != nil {
		return nil, err
	}

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, identityFile), []byte(id.String()+"\n"), 0o600); err != nil {
		return nil, err
	}
	recipient := id.Recipient().String()

	token, err := requestIDToken(ctx, env, oidc.Audience(recipient))
	if err != nil {
		return nil, err
	}
	checkRunID, err := ownCheckRunID(token)
	if err != nil {
		return nil, err
	}

	req := delivery.Request{
		Format:    delivery.FormatVersion,
		Recipient: recipient,
		IDToken:   token,
		Secrets:   secrets,
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	body, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return nil, err
	}
	reqDir := filepath.Join(dir, "request")
	if err := os.Mkdir(reqDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(reqDir, delivery.RequestFile), body, 0o600); err != nil {
		return nil, err
	}
	env.logf("Requesting %s for this job (check run %s).", strings.Join(secrets, ", "), checkRunID)
	return &PrepareResult{Dir: dir, RequestDir: reqDir, Artifact: delivery.RequestArtifact(checkRunID)}, nil
}

// ownCheckRunID reads the job's check run ID from its own token, which came
// straight from the Actions runtime.
func ownCheckRunID(token string) (string, error) {
	claims, err := oidc.ReadUnverified(token)
	if err != nil {
		return "", err
	}
	if claims.CheckRunID == "" {
		return "", errors.New("the OIDC token has no check_run_id claim; release-it needs it to identify the job")
	}
	if err := delivery.ValidateCheckRunID(claims.CheckRunID); err != nil {
		return "", err
	}
	return claims.CheckRunID, nil
}

// requestIDToken asks the Actions runtime for an OIDC token with the given
// audience. The job needs "id-token: write".
func requestIDToken(ctx context.Context, env *Env, audience string) (string, error) {
	reqURL, reqToken := env.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), env.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqToken == "" {
		return "", errors.New("no OIDC token available: the job needs \"permissions: id-token: write\"")
	}
	u, err := url.Parse(reqURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "bearer "+reqToken)
	resp, err := env.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("request the OIDC token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("request the OIDC token: %s", resp.Status)
	}
	var r struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return "", fmt.Errorf("read the OIDC token: %w", err)
	}
	if r.Value == "" {
		return "", errors.New("the OIDC token response is empty")
	}
	return r.Value, nil
}

// WaitResult tells the composite action where the secrets are and what to
// upload as the acknowledgement.
type WaitResult struct {
	SecretsDir string
	AckDir     string
	Artifact   string
}

// Wait polls for the payload ref, checks and decrypts the payload, masks the
// values, writes each secret to <dir>/secrets/<name> and the
// acknowledgement for upload.
func Wait(ctx context.Context, env *Env, dir string, timeout, interval time.Duration) (*WaitResult, error) {
	if err := checkWorkDir(dir); err != nil {
		return nil, err
	}
	idText, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		return nil, fmt.Errorf("read the ephemeral key (was prepare run?): %w", err)
	}
	id, err := age.ParseHybridIdentity(strings.TrimSpace(string(idText)))
	if err != nil {
		return nil, err
	}
	reqBody, err := os.ReadFile(filepath.Join(dir, "request", delivery.RequestFile))
	if err != nil {
		return nil, err
	}
	req, err := delivery.ParseRequest(reqBody)
	if err != nil {
		return nil, err
	}
	checkRunID, err := ownCheckRunID(req.IDToken)
	if err != nil {
		return nil, err
	}
	binding := delivery.Binding{RunID: env.Getenv("GITHUB_RUN_ID"), RunAttempt: env.Getenv("GITHUB_RUN_ATTEMPT"), CheckRunID: checkRunID}
	if binding.RunID == "" || binding.RunAttempt == "" {
		return nil, errors.New("GITHUB_RUN_ID or GITHUB_RUN_ATTEMPT is not set")
	}

	gh, err := env.GitHub()
	if err != nil {
		return nil, err
	}
	ref := delivery.PayloadRef(binding)
	env.logf("Waiting up to %s for a maintainer to run: release-it deliver --run %s", timeout, binding.RunID)
	ciphertext, err := pollRef(ctx, env, gh, ref, timeout, interval)
	if err != nil {
		return nil, err
	}

	payload, err := delivery.Open(ciphertext, id, binding)
	if err != nil {
		return nil, err
	}
	if err := sameNames(payload.Names(), req.Secrets); err != nil {
		return nil, err
	}
	// The key has done its job; the secrets go next to it.
	if err := os.Remove(filepath.Join(dir, identityFile)); err != nil {
		return nil, err
	}

	secretsDir := filepath.Join(dir, "secrets")
	if err := os.Mkdir(secretsDir, 0o700); err != nil {
		return nil, err
	}
	for _, name := range payload.Names() {
		value := payload.Secrets[name]
		mask(env.Out, value)
		if err := os.WriteFile(filepath.Join(secretsDir, name), value, 0o600); err != nil {
			return nil, err
		}
	}

	ackDir := filepath.Join(dir, "ack")
	if err := os.Mkdir(ackDir, 0o700); err != nil {
		return nil, err
	}
	ack, err := json.Marshal(delivery.Ack{Format: delivery.FormatVersion, Binding: binding})
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(ackDir, delivery.AckFile), ack, 0o600); err != nil {
		return nil, err
	}
	env.logf("Received %s.", strings.Join(payload.Names(), ", "))
	return &WaitResult{SecretsDir: secretsDir, AckDir: ackDir, Artifact: delivery.AckArtifact(binding.CheckRunID)}, nil
}

func pollRef(ctx context.Context, env *Env, gh GitHub, ref string, timeout, interval time.Duration) ([]byte, error) {
	deadline := env.now().Add(timeout)
	for {
		data, found, err := gh.RefBlob(ref)
		if err != nil {
			return nil, err
		}
		if found {
			return data, nil
		}
		if env.now().After(deadline) {
			return nil, fmt.Errorf("no delivery within %s", timeout)
		}
		if err := env.sleep(ctx, interval); err != nil {
			return nil, err
		}
	}
}

func sameNames(got, want []string) error {
	w := append([]string(nil), want...)
	sort.Strings(w)
	if strings.Join(got, ",") != strings.Join(w, ",") {
		return fmt.Errorf("the payload holds %v, the request asked for %v", got, w)
	}
	return nil
}

// mask registers every line of a text secret with the runner's log masking.
// Binary secrets cannot appear in the log as such and are not registered.
func mask(out io.Writer, value []byte) {
	if !utf8.Valid(value) {
		return
	}
	for _, line := range strings.Split(string(value), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fmt.Fprintf(out, "::add-mask::%s\n", escapeCommand(line))
	}
}

// escapeCommand escapes a workflow command value as the Actions toolkit
// does.
func escapeCommand(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	return strings.ReplaceAll(s, "\n", "%0A")
}

// checkWorkDir accepts only a directory prepare created.
func checkWorkDir(dir string) error {
	if dir == "" {
		return errors.New("no work directory given")
	}
	if !strings.HasPrefix(filepath.Base(dir), dirPrefix) {
		return fmt.Errorf("%s is not a release-it work directory", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
		return fmt.Errorf("%s is not a release-it work directory", dir)
	}
	return nil
}

// Cleanup removes the work directory with the ephemeral key and the
// secrets. A directory that does not exist is fine; one without the marker
// is refused.
func Cleanup(env *Env, dir string) error {
	if dir == "" {
		env.logf("Nothing to clean up.")
		return nil
	}
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		env.logf("Nothing to clean up.")
		return nil
	}
	if err := checkWorkDir(dir); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	env.logf("Removed the ephemeral key and the secrets.")
	return nil
}

// SecretNamesValid checks names before anything is requested.
func SecretNamesValid(names []string) error {
	if len(names) == 0 {
		return errors.New("name at least one secret")
	}
	for _, n := range names {
		if err := vault.ValidateName(n); err != nil {
			return err
		}
	}
	return nil
}
