// Package runner implements the runner side of a delivery (spec-v1.md sections
// 5.3, 7 and 8): prepare (key, OIDC token, request), wait (payload,
// secrets, acknowledgement) and cleanup. The composite action runs prepare,
// uploads the request with actions/upload-artifact, runs wait, and uploads
// the acknowledgement.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/maintainers"
	"github.com/gesellix/placet/internal/oidc"
	"github.com/gesellix/placet/internal/secret"
)

const (
	marker       = ".placet-receive"
	identityFile = "identity"
	dirPrefix    = "placet-"
)

// GitHub is the part of the GitHub API the runner needs.
type GitHub interface {
	RefBlob(ref string) (data []byte, found bool, err error)
	// FileAt returns a file at a commit; github.ErrNotFound if it is
	// missing.
	FileAt(path, ref string) ([]byte, error)
}

// Env carries the runner's environment, replaceable in tests.
type Env struct {
	Getenv func(string) string
	HTTP   *http.Client
	GitHub func() (GitHub, error)
	Out    io.Writer // the step's stdout: logs and workflow commands
	Now    func() time.Time
	Sleep  func(context.Context, time.Duration) error
	// Version is the placet version, for the log and the step summary.
	Version string
	// ShmDir is memory-backed storage; empty means /dev/shm.
	ShmDir string
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) version() string {
	if e.Version == "" {
		return "dev"
	}
	return e.Version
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

// debugf writes a line that GitHub shows only with debug logging on
// (re-run with "Enable debug logging", or RUNNER_DEBUG=1). Never pass
// secret values.
func (e *Env) debugf(format string, args ...any) {
	e.logf("::debug::"+format, args...)
}

// summary appends Markdown to the job's step summary, which stays with
// the run after its logs and artifacts expire. Failing to write it is not
// worth failing the job for.
func (e *Env) summary(markdown string) {
	path := e.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err == nil {
		_, err = f.WriteString(markdown)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		e.logf("::warning::could not write the step summary: %v", err)
	}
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
func Prepare(ctx context.Context, env *Env, secrets []string) (res *PrepareResult, err error) {
	base, err := env.baseDir()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, dirPrefix)
	if err != nil {
		return nil, err
	}
	defer func() {
		// A failed prepare leaves no key behind; cleanup only knows the
		// directory from prepare's outputs.
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}()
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
	if err := needsEnvironment(token); err != nil {
		return nil, err
	}

	req := delivery.Request{
		Format:    delivery.RequestFormat,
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
	env.logf("placet %s: requesting %s for this job (check run %s).", env.version(), strings.Join(secrets, ", "), checkRunID)
	return &PrepareResult{Dir: dir, RequestDir: reqDir, Artifact: delivery.RequestArtifact(checkRunID)}, nil
}

// needsEnvironment refuses a job without an Environment. Every delivery
// profile names one, so deliver would refuse the request, and the job would
// wait until its timeout.
func needsEnvironment(token string) error {
	claims, err := oidc.ReadUnverified(token)
	if err != nil {
		return err
	}
	if claims.Environment == "" {
		return errors.New("the job has no environment, which every delivery profile requires: add \"environment: <name>\" to the job, with the name from .placet/delivery")
	}
	return nil
}

// ownCheckRunID reads the job's check run ID from its own token, which came
// straight from the Actions runtime.
func ownCheckRunID(token string) (string, error) {
	claims, err := oidc.ReadUnverified(token)
	if err != nil {
		return "", err
	}
	if claims.CheckRunID == "" {
		return "", errors.New("the OIDC token has no check_run_id claim; placet needs it to identify the job")
	}
	if err := delivery.ValidateCheckRunID(claims.CheckRunID); err != nil {
		return "", err
	}
	return claims.CheckRunID, nil
}

// requestIDToken asks the Actions runtime for an OIDC token with the given
// audience. The job needs "id-token: write". Server errors and network
// failures are tried again a few times.
func requestIDToken(ctx context.Context, env *Env, audience string) (string, error) {
	delay := time.Second
	for attempt := 0; ; attempt++ {
		token, again, err := requestIDTokenOnce(ctx, env, audience)
		if err == nil || !again || attempt == tokenRetries {
			return token, err
		}
		env.logf("::warning::%v, trying again", err)
		if err := env.sleep(ctx, delay); err != nil {
			return "", err
		}
		delay *= 2
	}
}

// tokenRetries is how often a failed token request is repeated.
const tokenRetries = 3

// requestIDTokenOnce also reports whether another attempt may help.
func requestIDTokenOnce(ctx context.Context, env *Env, audience string) (token string, again bool, err error) {
	reqURL, reqToken := env.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), env.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if reqURL == "" || reqToken == "" {
		return "", false, errors.New("no OIDC token available: the job needs \"permissions: id-token: write\"")
	}
	u, err := url.Parse(reqURL)
	if err != nil {
		return "", false, err
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "bearer "+reqToken)
	resp, err := env.HTTP.Do(req)
	if err != nil {
		return "", ctx.Err() == nil, fmt.Errorf("request the OIDC token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		again = resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return "", again, fmt.Errorf("request the OIDC token: %s", resp.Status)
	}
	var r struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return "", false, fmt.Errorf("read the OIDC token: %w", err)
	}
	if r.Value == "" {
		return "", false, errors.New("the OIDC token response is empty")
	}
	return r.Value, false, nil
}

// WaitResult tells the composite action where the secrets are and what to
// upload as the acknowledgement.
type WaitResult struct {
	SecretsDir string
	AckDir     string
	Artifact   string
	Signer     string // the maintainer who signed the payload
}

// WaitOptions control Wait.
type WaitOptions struct {
	Dir      string // the work directory from Prepare
	Timeout  time.Duration
	Interval time.Duration
	// ConfigDir is the placet directory in the repository, relative to its
	// root; empty means $PLACET_CONFIG_DIR, or else ".placet". The payload's
	// signature is checked against <ConfigDir>/maintainers at the run's
	// commit (GITHUB_SHA).
	ConfigDir string
}

// DefaultConfigDir is the placet directory in a repository.
const DefaultConfigDir = ".placet"

// EnvConfigDir sets the placet directory for Wait when the flag is not
// given; the receive action uses it.
const EnvConfigDir = "PLACET_CONFIG_DIR"

// Wait polls for the payload ref, checks the maintainer's signature,
// decrypts the payload, masks the values, writes each secret to
// <dir>/secrets/<name> and the acknowledgement for upload.
func Wait(ctx context.Context, env *Env, o WaitOptions) (*WaitResult, error) {
	dir := o.Dir
	if err := checkWorkDir(dir); err != nil {
		return nil, err
	}
	id, req, err := readRequest(dir)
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
	repo, sha := env.Getenv("GITHUB_REPOSITORY"), env.Getenv("GITHUB_SHA")
	if repo == "" || sha == "" {
		return nil, errors.New("GITHUB_REPOSITORY or GITHUB_SHA is not set")
	}

	gh, err := env.GitHub()
	if err != nil {
		return nil, err
	}
	configDir := o.ConfigDir
	if configDir == "" {
		configDir = env.Getenv(EnvConfigDir)
	}
	list, err := loadMaintainers(gh, configDir, sha)
	if err != nil {
		return nil, err
	}
	env.debugf("checking signatures against %d maintainer(s) from the maintainers file at %s", len(list.Entries()), sha)
	ref := delivery.PayloadRef(binding)
	env.debugf("polling refs/%s every %s", ref, o.Interval)
	env.logf("Waiting up to %s for a maintainer to run: placet deliver --run %s", o.Timeout, binding.RunID)
	ciphertext, err := pollRef(ctx, env, gh, ref, o.Timeout, o.Interval)
	if err != nil {
		return nil, err
	}

	payload, err := delivery.Open(ciphertext, id, delivery.Expect{
		Binding:     binding,
		Maintainers: list,
		Repository:  repo,
		Recipient:   req.Recipient,
	})
	if err != nil {
		return nil, err
	}
	if err := sameNames(payload.Names(), req.Secrets); err != nil {
		return nil, err
	}
	res, err := writeReceived(env, dir, binding, payload)
	if err != nil {
		return nil, err
	}
	at := env.now().UTC().Format("2006-01-02 15:04:05 UTC")
	env.logf("Received %s at %s, delivered and signed by %s.", strings.Join(payload.Names(), ", "), at, payload.Signer)
	env.summary(receivedSummary(payload, binding, at, env.version()))
	return res, nil
}

// receivedSummary records who delivered which secrets (names only).
func receivedSummary(p *delivery.Payload, b delivery.Binding, at, version string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "### placet: secrets received\n\nDelivered and signed by `%s` for check run %s (run %s, attempt %s):\n\n", p.Signer, b.CheckRunID, b.RunID, b.RunAttempt)
	for _, n := range p.Names() {
		fmt.Fprintf(&sb, "- `%s`\n", n)
	}
	fmt.Fprintf(&sb, "\nReceived at %s with placet %s.\n\n", at, version)
	return sb.String()
}

// readRequest reads the ephemeral key and the request Prepare wrote.
func readRequest(dir string) (*age.HybridIdentity, *delivery.Request, error) {
	idText, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		return nil, nil, fmt.Errorf("read the ephemeral key (was prepare run?): %w", err)
	}
	id, err := age.ParseHybridIdentity(strings.TrimSpace(string(idText)))
	if err != nil {
		return nil, nil, err
	}
	reqBody, err := os.ReadFile(filepath.Join(dir, "request", delivery.RequestFile))
	if err != nil {
		return nil, nil, err
	}
	req, err := delivery.ParseRequest(reqBody)
	if err != nil {
		return nil, nil, err
	}
	return id, req, nil
}

// writeReceived removes the ephemeral key, masks and writes the secrets,
// and writes the acknowledgement.
func writeReceived(env *Env, dir string, binding delivery.Binding, payload *delivery.Payload) (*WaitResult, error) {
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
	ack, err := json.Marshal(delivery.Ack{Format: delivery.AckFormat, Binding: binding, Nonce: payload.Nonce})
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(ackDir, delivery.AckFile), ack, 0o600); err != nil {
		return nil, err
	}
	return &WaitResult{SecretsDir: secretsDir, AckDir: ackDir, Artifact: delivery.AckArtifact(binding.CheckRunID), Signer: payload.Signer}, nil
}

// loadMaintainers reads the maintainers list of the run's own commit, which
// decides whose signature a payload may carry.
func loadMaintainers(gh GitHub, configDir, sha string) (*maintainers.List, error) {
	if configDir == "" {
		configDir = DefaultConfigDir
	}
	clean := path.Clean(strings.ReplaceAll(configDir, "\\", "/"))
	if !filepath.IsLocal(clean) || strings.HasPrefix(clean, "/") {
		return nil, fmt.Errorf("the placet directory %q must be a path inside the repository", configDir)
	}
	file := path.Join(clean, "maintainers")
	data, err := gh.FileAt(file, sha)
	if errors.Is(err, github.ErrNotFound) {
		return nil, fmt.Errorf("no %s at commit %s: the runner checks who signed the delivery against it (set config-dir if .placet is elsewhere)", file, sha)
	}
	if err != nil {
		return nil, err
	}
	list, err := maintainers.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s at commit %s: %w", file, sha, err)
	}
	return list, nil
}

// pollMax is the longest delay between polls placet chooses itself; a
// longer one was asked for by GitHub (rate limit).
const pollMax = time.Minute

// pollRef polls for the payload ref until the deadline. Transient API
// errors (server errors, rate limits, network failures) do not end the
// wait; they slow it down. No wait goes beyond the deadline, also when a
// rate limit resets later: the last attempt is the one at the deadline.
func pollRef(ctx context.Context, env *Env, gh GitHub, ref string, timeout, interval time.Duration) ([]byte, error) {
	start := env.now()
	deadline := start.Add(timeout)
	backoff := github.Backoff{Base: interval, Max: pollMax}
	var lastErr error
	for {
		data, found, err := gh.RefBlob(ref)
		wait := pollInterval(interval, env.now().Sub(start))
		switch {
		case err == nil && found:
			return data, nil
		case err == nil:
			backoff.Reset()
			lastErr = nil
			env.debugf("no payload at refs/%s yet", ref)
		default:
			d, transient := backoff.Next(err)
			if !transient {
				return nil, fmt.Errorf("read refs/%s: %w", ref, err)
			}
			switch {
			case d > pollMax:
				// Asked for by GitHub: say how long it takes.
				d = min(d, deadline.Sub(env.now()))
				env.logf("::warning::reading refs/%s failed, retrying in %s: %v", ref, max(0, d).Round(time.Second), err)
			case lastErr == nil:
				env.logf("::warning::reading refs/%s failed, retrying: %v", ref, err)
			}
			lastErr, wait = err, d
		}
		left := deadline.Sub(env.now())
		if left <= 0 {
			if lastErr != nil {
				return nil, fmt.Errorf("no delivery within %s (last error: %w)", timeout, lastErr)
			}
			return nil, fmt.Errorf("no delivery within %s", timeout)
		}
		if err := env.sleep(ctx, min(wait, left)); err != nil {
			return nil, err
		}
	}
}

// pollInterval slows the polling down the longer a job waits: every poll
// is an API request on the job's GITHUB_TOKEN, whose rate limit the whole
// repository shares (1,000 requests per hour), and several matrix legs may
// wait at once. A maintainer who delivers early is noticed within base;
// later, within 15 and then 30 seconds, which deliver waits for anyway.
func pollInterval(base, waited time.Duration) time.Duration {
	switch {
	case waited < time.Minute:
		return base
	case waited < 5*time.Minute:
		return max(base, 15*time.Second)
	default:
		return max(base, 30*time.Second)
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
		return fmt.Errorf("%s is not a placet work directory", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
		return fmt.Errorf("%s is not a placet work directory", dir)
	}
	return nil
}

// Cleanup removes the work directory with the ephemeral key and the
// secrets. A directory that does not exist is fine; one without the marker
// is refused.
func Cleanup(env *Env, dir string) error {
	if dir == "" {
		env.logf("Nothing to clean up.")
		if left := workDirs(env); len(left) > 0 {
			env.logf("::warning::cleanup got no directory, but there are work directories of placet receive on this runner: %s. "+
				"If this job received secrets, pass cleanup the \"dir\" output of its receive step (check the step's id).", strings.Join(left, ", "))
		}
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

// workDirs finds the work directories on this runner.
func workDirs(env *Env) []string {
	bases := []string{env.ShmDir, env.Getenv("RUNNER_TEMP")}
	if env.ShmDir == "" {
		bases[0] = "/dev/shm"
	}
	var found []string
	for _, base := range bases {
		if base == "" {
			continue
		}
		dirs, _ := filepath.Glob(filepath.Join(base, dirPrefix+"*"))
		for _, d := range dirs {
			if checkWorkDir(d) == nil {
				found = append(found, d)
			}
		}
	}
	return found
}

// SecretNamesValid checks names before anything is requested.
func SecretNamesValid(names []string) error {
	if len(names) == 0 {
		return errors.New("no secrets requested: set the \"secrets\" input of the receive action to their names")
	}
	for _, n := range names {
		if err := secret.ValidateName(n); err != nil {
			return err
		}
	}
	return nil
}
