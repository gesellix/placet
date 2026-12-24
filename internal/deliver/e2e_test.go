package deliver_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/maintainers"
	"github.com/gesellix/placet/internal/oidc"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/runner"
	"github.com/gesellix/placet/internal/signing"
	"github.com/gesellix/placet/internal/vault"
)

// fakeGitHub keeps runs, artifacts and refs in memory.
type fakeGitHub struct {
	mu        sync.Mutex
	repoID    string
	run       github.Run
	artifacts []fakeArtifact
	blobs     map[string][]byte
	refs      map[string]string
	refsEver  []string
	pending   []github.PendingDeployment // of run, not of otherRuns
	approved  []int64
	// beforePending runs once, before PendingDeployments answers.
	beforePending func()
	jobs          map[int64]github.Job
	files         map[string][]byte // "<commit>:<path>"
	// fail makes the next calls of a method ("Artifacts", "RefBlob") fail
	// with the given errors, in order.
	fail map[string][]error
	// otherRuns are listed by ActiveRuns and CommitRuns besides run.
	otherRuns []github.Run
	// tags maps a tag to its commit.
	tags map[string]string
	// commitRunsCalls counts CommitRuns calls; hideRunsUntil lists no run
	// before that many calls, like a run that starts after deliver.
	commitRunsCalls, hideRunsUntil int
	// artifactsByRun lists an artifact only for the run of the job it
	// names, for tests with several runs; off, every run lists all of
	// them, so a request can claim a job of another run.
	artifactsByRun bool
	// activeRunsCalls counts ActiveRuns calls; it lists nothing before
	// hideActiveUntil calls.
	activeRunsCalls, hideActiveUntil int
	// downloads counts ArtifactFile calls that found a file, by artifact ID.
	downloads map[int64]int
	// loseAnswer: a planned CreateRef error comes after the ref was created.
	loseAnswer bool
}

// failing returns the next planned error of a method; f.mu must be held.
func (f *fakeGitHub) failing(method string) error {
	errs := f.fail[method]
	if len(errs) == 0 {
		return nil
	}
	f.fail[method] = errs[1:]
	return errs[0]
}

type fakeArtifact struct {
	id      int64
	name    string
	files   map[string][]byte
	expired bool
}

func newFakeGitHub() *fakeGitHub {
	return &fakeGitHub{
		repoID: "2",
		run: github.Run{
			ID: 100, Attempt: 1, Status: "in_progress",
			Path: ".github/workflows/release.yml", HeadBranch: "v1.2.3", HeadSHA: "abc", Event: "push",
		},
		tags:  map[string]string{"v1.2.3": "abc"},
		blobs: map[string][]byte{},
		refs:  map[string]string{},
		jobs: map[int64]github.Job{
			555: {ID: 555, RunID: 100, RunAttempt: 1, Status: "in_progress", Name: "sign"},
		},
	}
}

func (f *fakeGitHub) Job(id int64) (*github.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[id]
	if !ok {
		return nil, errors.New("HTTP 404: Not Found")
	}
	return &j, nil
}

// renameArtifacts plays a job that publishes its request under another
// job's name.
func (f *fakeGitHub) renameArtifacts(from, to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.artifacts {
		if f.artifacts[i].name == from {
			f.artifacts[i].name = to
		}
	}
}

func (f *fakeGitHub) upload(name string, files map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.artifacts = append(f.artifacts, fakeArtifact{id: int64(len(f.artifacts) + 1), name: name, files: files})
}

func (f *fakeGitHub) RepoID() (string, error) { return f.repoID, nil }
func (f *fakeGitHub) Run(id int64) (*github.Run, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range append([]github.Run{f.run}, f.otherRuns...) {
		if r.ID == id {
			return &r, nil
		}
	}
	return nil, errors.New("no such run")
}
func (f *fakeGitHub) CommitRuns(sha string) ([]github.Run, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commitRunsCalls++
	if err := f.failing("CommitRuns"); err != nil {
		return nil, err
	}
	if f.commitRunsCalls <= f.hideRunsUntil {
		return nil, nil
	}
	var out []github.Run
	for _, r := range append([]github.Run{f.run}, f.otherRuns...) {
		if r.HeadSHA == sha {
			out = append(out, r)
		}
	}
	return out, nil
}
func (f *fakeGitHub) TagCommit(tag string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if sha, ok := f.tags[tag]; ok {
		return sha, nil
	}
	return "", errors.New("HTTP 404: Not Found")
}
func (f *fakeGitHub) setRun(id int64, change func(r *github.Run)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.run.ID == id {
		change(&f.run)
	}
	for i := range f.otherRuns {
		if f.otherRuns[i].ID == id {
			change(&f.otherRuns[i])
		}
	}
}
func (f *fakeGitHub) ActiveRuns() ([]github.Run, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activeRunsCalls++
	if f.activeRunsCalls <= f.hideActiveUntil {
		return nil, nil
	}
	return append([]github.Run{f.run}, f.otherRuns...), nil
}
func (f *fakeGitHub) Artifacts(runID int64, name string) ([]github.Artifact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("Artifacts"); err != nil {
		return nil, err
	}
	var out []github.Artifact
	for _, a := range f.artifacts {
		// An artifact belongs to the run of the job it names, if that job
		// is known.
		id, ok := delivery.RequestCheckRunID(a.name)
		if !ok {
			id, ok = delivery.AckCheckRunID(a.name)
		}
		if ok && f.artifactsByRun {
			if n, err := strconv.ParseInt(id, 10, 64); err == nil {
				if j, known := f.jobs[n]; known && j.RunID != runID {
					continue
				}
			}
		}
		if name == "" || a.name == name {
			out = append(out, github.Artifact{ID: a.id, Name: a.name, Expired: a.expired})
		}
	}
	return out, nil
}
func (f *fakeGitHub) ArtifactFile(id int64, file string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("ArtifactFile"); err != nil {
		return nil, err
	}
	for _, a := range f.artifacts {
		if a.id == id {
			if b, ok := a.files[file]; ok {
				if f.downloads == nil {
					f.downloads = map[int64]int{}
				}
				f.downloads[id]++
				return b, nil
			}
			return nil, fmt.Errorf("%w: it holds no %s", github.ErrBadArtifact, file)
		}
	}
	return nil, errors.New("no such artifact")
}
func (f *fakeGitHub) PendingDeployments(runID int64) ([]github.PendingDeployment, error) {
	f.mu.Lock()
	before := f.beforePending
	f.beforePending = nil
	f.mu.Unlock()
	if before != nil {
		before()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("PendingDeployments"); err != nil {
		return nil, err
	}
	if runID != f.run.ID {
		return nil, nil
	}
	return append([]github.PendingDeployment(nil), f.pending...), nil
}
func (f *fakeGitHub) ApproveDeployment(runID, envID int64, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("ApproveDeployment"); err != nil {
		return err
	}
	if runID != f.run.ID {
		return fmt.Errorf("run %d waits for no approval", runID)
	}
	f.approved = append(f.approved, envID)
	f.pending = slices.DeleteFunc(f.pending, func(p github.PendingDeployment) bool { return p.EnvironmentID == envID })
	return nil
}
func (f *fakeGitHub) CreateBlob(data []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:20])
	f.blobs[sha] = append([]byte(nil), data...)
	return sha, nil
}
func (f *fakeGitHub) CreateRef(ref, sha string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("CreateRef"); err != nil {
		if f.loseAnswer {
			f.refs[ref] = sha
			f.refsEver = append(f.refsEver, ref)
		}
		return err
	}
	if _, ok := f.refs[ref]; ok {
		return &api.HTTPError{StatusCode: http.StatusUnprocessableEntity, Message: "Reference already exists", Headers: http.Header{}}
	}
	f.refs[ref] = sha
	f.refsEver = append(f.refsEver, ref)
	return nil
}
func (f *fakeGitHub) DeleteRef(ref string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("DeleteRef"); err != nil {
		return err
	}
	delete(f.refs, ref)
	return nil
}
func (f *fakeGitHub) RefSHA(ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if tag, ok := strings.CutPrefix(ref, "tags/"); ok {
		if err := f.failing("RefSHA"); err != nil {
			return "", err
		}
		return f.tags[tag], nil
	}
	return f.refs[ref], nil
}
func (f *fakeGitHub) CommitTags(sha string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("CommitTags"); err != nil {
		return nil, err
	}
	var out []string
	for tag, commit := range f.tags {
		if commit == sha {
			out = append(out, tag)
		}
	}
	sort.Strings(out)
	return out, nil
}
func (f *fakeGitHub) FileAt(path, ref string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[ref+":"+path]
	if !ok {
		return nil, github.ErrNotFound
	}
	return b, nil
}
func (f *fakeGitHub) RefBlob(ref string) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failing("RefBlob"); err != nil {
		return nil, false, err
	}
	sha, ok := f.refs[ref]
	if !ok {
		return nil, false, nil
	}
	return f.blobs[sha], true, nil
}

// issuer signs tokens like GitHub's OIDC provider.
type issuer struct {
	key    *rsa.PrivateKey
	claims func(aud string) map[string]any

	mu       sync.Mutex
	checkRun string // the check_run_id of the next token
}

func (i *issuer) setCheckRun(id string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.checkRun = id
}

func (i *issuer) currentCheckRun() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.checkRun
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &issuer{key: k, checkRun: "555"}
	i.claims = func(aud string) map[string]any {
		now := time.Now().Unix()
		return map[string]any{
			"check_run_id": i.currentCheckRun(), "ref_protected": "true",
			"iss": oidc.Issuer, "aud": aud, "iat": now, "nbf": now, "exp": now + 300,
			"repository_id": "2", "run_id": "100", "run_attempt": "1",
			"environment": "release", "ref": "refs/tags/v1.2.3", "ref_type": "tag",
			"workflow_ref":     "o/r/.github/workflows/release.yml@refs/tags/v1.2.3",
			"job_workflow_ref": "o/r/.github/workflows/release.yml@refs/tags/v1.2.3",
			"workflow_sha":     "abc", "actor": "alice", "event_name": "push",
			"repository": "o/r",
		}
	}
	return i
}

func (i *issuer) keySet(t *testing.T) oidc.KeySet {
	t.Helper()
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(i.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(i.key.E)).Bytes()),
	}}})
	ks, err := oidc.ParseJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func (i *issuer) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(map[string]string{"alg": "RS256", "kid": "k", "typ": "JWT"}) + "." + enc(claims)
	digest := sha256.Sum256([]byte(input))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, digest[:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// The Actions runtime's token endpoint.
func (i *issuer) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "bearer request-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": i.sign(i.claims(r.URL.Query().Get("audience")))})
	}))
	t.Cleanup(srv.Close)
	return srv
}

const deliveryFile = `format: 1

[release]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     keystore keystore-password
`

type setup struct {
	gh          *fakeGitHub
	iss         *issuer
	vault       *vault.Vault
	identity    *age.HybridIdentity
	signer      signing.Signer
	maint       *maintainers.List
	set         *profiles.Set
	renv        *runner.Env
	out         *bytes.Buffer
	summaryFile string
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	s := &setup{gh: newFakeGitHub(), iss: newIssuer(t), out: &bytes.Buffer{}}
	var err error
	s.identity, err = age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s.vault = vault.New(filepath.Join(t.TempDir(), "vault"), "o/r")
	rcpts := []age.Recipient{s.identity.Recipient()}
	sk, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	s.maint = &maintainers.List{}
	if err := s.maint.Add(maintainers.Maintainer{Login: "alice", Recipient: s.identity.Recipient(), Signing: sk.Public()}); err != nil {
		t.Fatal(err)
	}
	signer := signing.Signer{Login: "alice", Key: sk}
	s.signer = signer
	// The runner checks the payload's signature against the maintainers
	// list of the run's commit.
	s.gh.files = map[string][]byte{"abc:.placet/maintainers": s.maint.Marshal()}
	if err := s.vault.Put("keystore", []byte{0x00, 0x01, 0xfe}, rcpts, signer); err != nil {
		t.Fatal(err)
	}
	if err := s.vault.Put("keystore-password", []byte("s3cret pass\n"), rcpts, signer); err != nil {
		t.Fatal(err)
	}
	if err := s.vault.Put("other", []byte("x"), rcpts, signer); err != nil {
		t.Fatal(err)
	}
	s.set, err = profiles.Parse(strings.NewReader(deliveryFile))
	if err != nil {
		t.Fatal(err)
	}
	srv := s.iss.server(t)
	vars := map[string]string{
		"GITHUB_JOB":                     "sign",
		"GITHUB_RUN_ID":                  "100",
		"GITHUB_RUN_ATTEMPT":             "1",
		"GITHUB_REPOSITORY":              "o/r",
		"GITHUB_SHA":                     "abc",
		"ACTIONS_ID_TOKEN_REQUEST_URL":   srv.URL + "/token?api-version=2.0",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token",
		"GITHUB_STEP_SUMMARY":            filepath.Join(t.TempDir(), "summary.md"),
	}
	s.summaryFile = vars["GITHUB_STEP_SUMMARY"]
	s.renv = &runner.Env{
		Getenv: func(k string) string { return vars[k] },
		HTTP:   srv.Client(),
		GitHub: func() (runner.GitHub, error) { return s.gh, nil },
		Out:    &syncWriter{w: s.out},
		ShmDir: t.TempDir(),
	}
	return s
}

func (s *setup) refsEver() []string {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	return append([]string(nil), s.gh.refsEver...)
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.String()
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (s *setup) deps(t *testing.T) deliver.Deps {
	t.Helper()
	return deliver.Deps{
		GitHub:      s.gh,
		Profiles:    s.set,
		Vault:       s.vault,
		Maintainers: s.maint,
		Identity:    func() (age.Identity, error) { return s.identity, nil },
		Signer:      func() (signing.Signer, error) { return s.signer, nil },
		KeySet:      func(context.Context) (oidc.KeySet, error) { return s.iss.keySet(t), nil },
		Confirm:     func(string) (bool, error) { return true, nil },
		Out:         &syncWriter{w: &bytes.Buffer{}},
	}
}

var opts = deliver.Options{Timeout: 5 * time.Second, Interval: 10 * time.Millisecond}

func wait(dir string, timeout time.Duration) runner.WaitOptions {
	return runner.WaitOptions{Dir: dir, Timeout: timeout, Interval: 10 * time.Millisecond}
}

// prepare runs the first step of the composite action and plays
// actions/upload-artifact.
func (s *setup) prepare(t *testing.T, secrets ...string) *runner.PrepareResult {
	t.Helper()
	res, err := runner.Prepare(context.Background(), s.renv, secrets)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(res.RequestDir, delivery.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	s.gh.upload(res.Artifact, map[string][]byte{delivery.RequestFile: body})
	return res
}

func TestEndToEnd(t *testing.T) {
	s := newSetup(t)
	prep := s.prepare(t, "keystore", "keystore-password")

	var wg sync.WaitGroup
	var waitRes *runner.WaitResult
	var waitErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		waitRes, waitErr = runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
		if waitErr == nil {
			ack, _ := os.ReadFile(filepath.Join(waitRes.AckDir, delivery.AckFile))
			s.gh.upload(waitRes.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
	}()

	if err := deliver.Deliver(context.Background(), s.deps(t), opts); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if waitErr != nil {
		t.Fatal(waitErr)
	}

	ks, err := os.ReadFile(filepath.Join(waitRes.SecretsDir, "keystore"))
	if err != nil || !bytes.Equal(ks, []byte{0x00, 0x01, 0xfe}) {
		t.Fatalf("keystore: %v %v", ks, err)
	}
	pw, _ := os.ReadFile(filepath.Join(waitRes.SecretsDir, "keystore-password"))
	if string(pw) != "s3cret pass\n" {
		t.Fatalf("password %q", pw)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(waitRes.SecretsDir, "keystore-password"))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	if !strings.Contains(s.out.String(), "::add-mask::s3cret pass") {
		t.Fatalf("password not masked:\n%s", s.out.String())
	}
	summary, _ := os.ReadFile(s.summaryFile)
	if !strings.Contains(string(summary), "Delivered and signed by `alice` for check run 555") || !strings.Contains(string(summary), "- `keystore-password`") || strings.Contains(string(summary), "s3cret") {
		t.Fatalf("step summary:\n%s", summary)
	}
	if strings.Contains(strings.ReplaceAll(s.out.String(), "::add-mask::s3cret pass", ""), "s3cret") {
		t.Fatal("password printed outside the mask command")
	}
	if _, err := os.Stat(filepath.Join(prep.Dir, "identity")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ephemeral key left behind after receiving")
	}
	if len(s.gh.refs) != 0 {
		t.Fatalf("refs left behind: %v", s.gh.refs)
	}
	if len(s.gh.refsEver) != 1 || s.gh.refsEver[0] != "placet/100-1-555" {
		t.Fatalf("refs created: %v", s.gh.refsEver)
	}

	if err := runner.Cleanup(s.renv, prep.Dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(prep.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("work directory left behind")
	}
}

func TestDeliverRefuses(t *testing.T) {
	cases := map[string]struct {
		secrets []string
		mutate  func(s *setup)
		after   func(s *setup) // after the request is published
		want    string
	}{
		"secret outside the profile": {
			secrets: []string{"keystore", "other"},
			want:    "does not allow other",
		},
		"other environment": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				base := s.iss.claims
				s.iss.claims = func(aud string) map[string]any {
					c := base(aud)
					c["environment"] = "staging"
					return c
				}
			},
			want: "environment",
		},
		"branch instead of tag": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				base := s.iss.claims
				s.iss.claims = func(aud string) map[string]any {
					c := base(aud)
					c["ref"], c["ref_type"] = "refs/heads/main", "branch"
					return c
				}
			},
			want: "ref",
		},
		"newer attempt": {
			secrets: []string{"keystore"},
			mutate:  func(s *setup) { s.gh.run.Attempt = 2 },
			want:    "attempt",
		},
		"job without a profile": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				s.gh.jobs[555] = github.Job{ID: 555, RunID: 100, RunAttempt: 1, Status: "in_progress", Name: "build"}
			},
			want: `no profile in .placet/delivery for job "build"`,
		},
		"request published under another job": {
			secrets: []string{"keystore"},
			after: func(s *setup) {
				s.gh.renameArtifacts(delivery.RequestArtifact("555"), delivery.RequestArtifact("556"))
			},
			want: `the token is for check run "555", the artifact for "556"`,
		},
		"job of another run": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				s.gh.jobs[555] = github.Job{ID: 555, RunID: 99, RunAttempt: 1, Status: "in_progress", Name: "sign"}
			},
			want: "belongs to run 99",
		},
		"job finished": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				s.gh.jobs[555] = github.Job{ID: 555, RunID: 100, RunAttempt: 1, Status: "completed", Name: "sign"}
			},
			want: "not in progress",
		},
		"unknown job": {
			secrets: []string{"keystore"},
			mutate:  func(s *setup) { delete(s.gh.jobs, 555) },
			want:    "look up the job",
		},
		"unprotected ref": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				base := s.iss.claims
				s.iss.claims = func(aud string) map[string]any {
					c := base(aud)
					c["ref_protected"] = "false"
					return c
				}
			},
			want: "not protected",
		},
		"several profiles fit": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				var err error
				s.set, err = profiles.Parse(strings.NewReader(deliveryFile + "\n[any]\nworkflow: .github/workflows/release.yml\njob: s*\nenvironment: release\nref: refs/tags/v*\nsecrets: keystore\n"))
				if err != nil {
					panic(err)
				}
			},
			want: "fits several profiles: [release], [any]",
		},
		"key swapped after the token was issued": {
			secrets: []string{"keystore"},
			mutate: func(s *setup) {
				base := s.iss.claims
				s.iss.claims = func(string) map[string]any { return base(oidc.Audience("age1pq1someoneelse")) }
			},
			want: "audience",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			if tc.mutate != nil {
				tc.mutate(s)
			}
			s.prepare(t, tc.secrets...)
			if tc.after != nil {
				tc.after(s)
			}
			err := deliver.Deliver(context.Background(), s.deps(t), opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %q", err, tc.want)
			}
			if len(s.gh.refsEver) != 0 {
				t.Fatal("published a payload despite the refusal")
			}
		})
	}
}

func TestDeliverAsksBeforeDelivering(t *testing.T) {
	s := newSetup(t)
	s.prepare(t, "keystore")
	deps := s.deps(t)
	var asked []string
	deps.Confirm = func(q string) (bool, error) { asked = append(asked, q); return false, nil }
	if err := deliver.Deliver(context.Background(), deps, opts); err == nil {
		t.Fatal("delivered without confirmation")
	}
	if len(asked) != 1 || len(s.gh.refsEver) != 0 {
		t.Fatalf("asked %v, refs %v", asked, s.gh.refsEver)
	}
}

func TestDeliverApprovesPendingDeployment(t *testing.T) {
	s := newSetup(t)
	s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true}}
	s.prepare(t, "keystore")
	// Stop at the delivery confirmation: only the approval matters here.
	deps := s.deps(t)
	deps.Confirm = func(q string) (bool, error) { return strings.HasPrefix(q, "Approve"), nil }
	_ = deliver.Deliver(context.Background(), deps, opts)
	if fmt.Sprint(s.gh.approved) != "[7]" {
		t.Fatalf("approved %v", s.gh.approved)
	}
}

// plant publishes a payload at the job's ref the way an attacker who can
// create refs could, before any maintainer delivers.
func (s *setup) plant(t *testing.T, prep *runner.PrepareResult, p delivery.Payload, format int, signer *signing.Signer) {
	t.Helper()
	req, err := os.ReadFile(filepath.Join(prep.RequestDir, delivery.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	r, err := delivery.ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := delivery.Seal(p, r.Recipient, format, signer)
	if err != nil {
		t.Fatal(err)
	}
	sha, _ := s.gh.CreateBlob(sealed)
	if err := s.gh.CreateRef("placet/100-1-555", sha); err != nil {
		t.Fatal(err)
	}
}

// The runner accepts only a payload a maintainer of the run's commit signed
// for exactly this job; it writes nothing for any other.
func TestRunnerRejectsPlantedPayload(t *testing.T) {
	bind := delivery.Binding{RunID: "100", RunAttempt: "1", CheckRunID: "555"}
	values := map[string][]byte{"keystore": []byte("attacker value")}
	mallory := func(t *testing.T) *signing.Signer {
		t.Helper()
		k, err := signing.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return &signing.Signer{Login: "mallory", Key: k}
	}
	cases := map[string]struct {
		plant func(t *testing.T, s *setup, prep *runner.PrepareResult)
		want  string
	}{
		"unsigned (format 1)": {
			plant: func(t *testing.T, s *setup, prep *runner.PrepareResult) {
				t.Helper()
				s.plant(t, prep, delivery.Payload{Binding: bind, Secrets: values}, 1, nil)
			},
			want: "unsigned",
		},
		"signed by someone who is not a maintainer": {
			plant: func(t *testing.T, s *setup, prep *runner.PrepareResult) {
				t.Helper()
				s.plant(t, prep, delivery.Payload{Binding: bind, Secrets: values, Repository: "o/r", Nonce: "n"}, 2, mallory(t))
			},
			want: "signed by mallory, who is not a maintainer",
		},
		"a maintainer's login with another key": {
			plant: func(t *testing.T, s *setup, prep *runner.PrepareResult) {
				t.Helper()
				m := mallory(t)
				m.Login = "alice"
				s.plant(t, prep, delivery.Payload{Binding: bind, Secrets: values, Repository: "o/r", Nonce: "n"}, 2, m)
			},
			want: "does not verify",
		},
		"signed for another attempt": {
			plant: func(t *testing.T, s *setup, prep *runner.PrepareResult) {
				t.Helper()
				other := bind
				other.RunAttempt = "2"
				s.plant(t, prep, delivery.Payload{Binding: other, Secrets: values, Repository: "o/r", Nonce: "n"}, 2, &s.signer)
			},
			want: "the payload is for run 100 attempt 2",
		},
		"signed for another repository": {
			plant: func(t *testing.T, s *setup, prep *runner.PrepareResult) {
				t.Helper()
				s.plant(t, prep, delivery.Payload{Binding: bind, Secrets: values, Repository: "o/other", Nonce: "n"}, 2, &s.signer)
			},
			want: "for repository",
		},
		"other secrets than requested": {
			plant: func(t *testing.T, s *setup, prep *runner.PrepareResult) {
				t.Helper()
				s.plant(t, prep, delivery.Payload{Binding: bind, Secrets: map[string][]byte{"keystore": []byte("x"), "other": []byte("y")},
					Repository: "o/r", Nonce: "n"}, 2, &s.signer)
			},
			want: "the payload holds [keystore other], the request asked for [keystore]",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			prep := s.prepare(t, "keystore")
			tc.plant(t, s, prep)
			_, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, time.Second))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error about %q", err, tc.want)
			}
			if _, err := os.Stat(filepath.Join(prep.Dir, "secrets")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("wrote secrets from a rejected payload")
			}
			if _, err := os.Stat(filepath.Join(prep.Dir, "ack")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("acknowledged a rejected payload")
			}
		})
	}
}

func TestRunnerNeedsMaintainersAtItsCommit(t *testing.T) {
	s := newSetup(t)
	s.gh.files = nil
	prep := s.prepare(t, "keystore")
	_, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, time.Second))
	if err == nil || !strings.Contains(err.Error(), "no .placet/maintainers at commit abc") {
		t.Fatalf("got %v", err)
	}

	s.gh.files = map[string][]byte{"abc:config/placet/maintainers": s.maint.Marshal()}
	o := wait(prep.Dir, time.Second)
	o.ConfigDir = "../outside"
	if _, err := runner.Wait(context.Background(), s.renv, o); err == nil || !strings.Contains(err.Error(), "inside the repository") {
		t.Fatalf("got %v", err)
	}
}

// The runner reads the maintainers list from another directory if told so.
func TestRunnerConfigDir(t *testing.T) {
	s := newSetup(t)
	s.gh.files = map[string][]byte{"abc:config/placet/maintainers": s.maint.Marshal()}
	prep := s.prepare(t, "keystore")
	var wg sync.WaitGroup
	var waitErr error
	wg.Add(1)
	// The receive action passes config-dir in the environment.
	getenv := s.renv.Getenv
	s.renv.Getenv = func(k string) string {
		if k == runner.EnvConfigDir {
			return "config/placet/"
		}
		return getenv(k)
	}
	go func() {
		defer wg.Done()
		res, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
		waitErr = err
		if err == nil {
			ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
			s.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
	}()
	if err := deliver.Deliver(context.Background(), s.deps(t), opts); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if waitErr != nil {
		t.Fatal(waitErr)
	}
}

// An acknowledgement another job uploads under the runner's artifact name
// carries no nonce and is ignored; the delivery waits for the real one.
func TestDeliverIgnoresForgedAck(t *testing.T) {
	s := newSetup(t)
	prep := s.prepare(t, "keystore")
	forged, _ := json.Marshal(delivery.Ack{Format: 2, Binding: delivery.Binding{RunID: "100", RunAttempt: "1", CheckRunID: "555"}, Nonce: "guess"})

	deps := s.deps(t)
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	var wg sync.WaitGroup
	var waitErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Wait until the payload is published, then upload the forged
		// acknowledgement first and the real one after it.
		for len(s.refsEver()) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		s.gh.upload(delivery.AckArtifact("555"), map[string][]byte{delivery.AckFile: forged})
		res, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
		waitErr = err
		if err == nil {
			time.Sleep(50 * time.Millisecond)
			ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
			s.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
	}()
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if waitErr != nil {
		t.Fatal(waitErr)
	}
	if !strings.Contains(out.String(), "Ignoring acknowledgement artifact") {
		t.Fatalf("forged acknowledgement not reported:\n%s", out.String())
	}
}

// A job pinned to an older receive action sends request format 1. It still
// gets its secrets, unsigned (it could not check a signature), and the
// maintainer is warned.
func TestDeliverToOlderRunner(t *testing.T) {
	s := newSetup(t)
	prep := s.prepare(t, "keystore")
	body, _ := os.ReadFile(filepath.Join(prep.RequestDir, delivery.RequestFile))
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	req["format"] = 1
	v1, _ := json.Marshal(req)
	s.gh.mu.Lock()
	s.gh.artifacts[0].files[delivery.RequestFile] = v1
	s.gh.mu.Unlock()
	id, err := os.ReadFile(filepath.Join(prep.Dir, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	runnerKey, err := age.ParseHybridIdentity(strings.TrimSpace(string(id)))
	if err != nil {
		t.Fatal(err)
	}

	deps := s.deps(t)
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	signed := false
	deps.Signer = func() (signing.Signer, error) { signed = true; return s.signer, nil }
	bind := delivery.Binding{RunID: "100", RunAttempt: "1", CheckRunID: "555"}
	var wg sync.WaitGroup
	var got *delivery.Payload
	var openErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		// The older runner: read the ref, open without a signature check,
		// acknowledge in format 1.
		for {
			data, found, _ := s.gh.RefBlob("placet/100-1-555")
			if found {
				got, openErr = delivery.Open(data, runnerKey, delivery.Expect{Binding: bind})
				ack, _ := json.Marshal(delivery.Ack{Format: 1, Binding: bind})
				s.gh.upload(delivery.AckArtifact("555"), map[string][]byte{delivery.AckFile: ack})
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if openErr != nil {
		t.Fatal(openErr)
	}
	if !bytes.Equal(got.Secrets["keystore"], []byte{0x00, 0x01, 0xfe}) || signed {
		t.Fatalf("payload %v, signed %v", got.Names(), signed)
	}
	if !strings.Contains(out.String(), "older receive action (request format 1)") {
		t.Fatalf("no warning:\n%s", out.String())
	}
}

func TestCleanupRefusesForeignDirectory(t *testing.T) {
	s := newSetup(t)
	foreign := filepath.Join(t.TempDir(), "placet-foreign")
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := runner.Cleanup(s.renv, foreign); err == nil {
		t.Fatal("removed a directory without the marker")
	}
	if err := runner.Cleanup(s.renv, filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatalf("missing directory: %v", err)
	}
}

// Two matrix legs of one job: same job ID, different check runs. One
// deliver run serves both, each with its own key and ref.
func TestDeliverMatrixLegs(t *testing.T) {
	s := newSetup(t)
	var err error
	s.set, err = profiles.Parse(strings.NewReader(strings.Replace(deliveryFile, "job:         sign", "job:         sign (*)", 1)))
	if err != nil {
		t.Fatal(err)
	}
	s.gh.jobs = map[int64]github.Job{
		601: {ID: 601, RunID: 100, RunAttempt: 1, Status: "in_progress", Name: "sign (arm64)"},
		602: {ID: 602, RunID: 100, RunAttempt: 1, Status: "in_progress", Name: "sign (amd64)"},
	}
	var preps []*runner.PrepareResult
	for _, id := range []string{"601", "602"} {
		s.iss.setCheckRun(id)
		preps = append(preps, s.prepare(t, "keystore"))
	}
	if preps[0].Artifact == preps[1].Artifact {
		t.Fatal("matrix legs share an artifact name")
	}

	var wg sync.WaitGroup
	errs := make([]error, len(preps))
	dirs := make([]string, len(preps))
	for i, prep := range preps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
			errs[i] = err
			if err == nil {
				dirs[i] = res.SecretsDir
				ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
				s.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
			}
		}()
	}
	deps := s.deps(t)
	fetched := 0
	keySet := deps.KeySet
	deps.KeySet = func(ctx context.Context) (oidc.KeySet, error) { fetched++; return keySet(ctx) }
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if fetched != 1 {
		t.Errorf("fetched the key set %d times for two legs", fetched)
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("leg %d: %v", i, err)
		}
		if b, _ := os.ReadFile(filepath.Join(dirs[i], "keystore")); !bytes.Equal(b, []byte{0x00, 0x01, 0xfe}) {
			t.Fatalf("leg %d: wrong keystore", i)
		}
	}
	refs := append([]string(nil), s.gh.refsEver...)
	sort.Strings(refs)
	if strings.Join(refs, ",") != "placet/100-1-601,placet/100-1-602" || len(s.gh.refs) != 0 {
		t.Fatalf("refs created %v, left %v", refs, s.gh.refs)
	}
}

// A vault entry that no maintainer signed is not delivered.
func TestDeliverRefusesUnsignedSecret(t *testing.T) {
	s := newSetup(t)
	mallory, _ := signing.Generate()
	if err := s.vault.Put("keystore", []byte("planted"), []age.Recipient{s.identity.Recipient()},
		signing.Signer{Login: "mallory", Key: mallory}); err != nil {
		t.Fatal(err)
	}
	prep := s.prepare(t, "keystore")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = runner.Wait(ctx, s.renv, wait(prep.Dir, 2*time.Second))
	}()
	defer func() { cancel(); <-done }()
	err := deliver.Deliver(context.Background(), s.deps(t), opts)
	if err == nil || !strings.Contains(err.Error(), "not a maintainer") {
		t.Fatalf("got %v", err)
	}
	if len(s.gh.refsEver) != 0 {
		t.Fatal("published a payload with an unsigned secret")
	}
}

// A maintainer's entry copied from another repository's vault is not
// delivered, although the same maintainer signed it.
func TestDeliverRefusesEntryOfAnotherRepository(t *testing.T) {
	s := newSetup(t)
	other := vault.New(s.vault.Dir, "o/critical")
	if err := other.Put("keystore", []byte("other repository's value"), []age.Recipient{s.identity.Recipient()}, s.signer); err != nil {
		t.Fatal(err)
	}
	prep := s.prepare(t, "keystore")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = runner.Wait(ctx, s.renv, wait(prep.Dir, 2*time.Second))
	}()
	defer func() { cancel(); <-done }()
	err := deliver.Deliver(context.Background(), s.deps(t), opts)
	if !errors.Is(err, vault.ErrOtherRepository) || !strings.Contains(err.Error(), "o/critical, not o/r") {
		t.Fatalf("got %v", err)
	}
	if len(s.gh.refsEver) != 0 {
		t.Fatal("published a payload with another repository's secret")
	}
}

func apiError(status int) error {
	return &api.HTTPError{StatusCode: status, Headers: http.Header{}}
}

// Server errors and rate limits while polling slow both sides down but do
// not end the delivery.
func TestDeliveryPollsThroughTransientErrors(t *testing.T) {
	s := newSetup(t)
	s.gh.fail = map[string][]error{
		"Artifacts": {apiError(502), apiError(429), apiError(503)},
		"RefBlob":   {apiError(500), apiError(502)},
	}
	prep := s.prepare(t, "keystore")
	var wg sync.WaitGroup
	var waitErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
		waitErr = err
		if err == nil {
			ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
			s.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
	}()
	deps := s.deps(t)
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if waitErr != nil {
		t.Fatal(waitErr)
	}
	if !strings.Contains(out.String(), "GitHub API error, retrying: list the run's artifacts: HTTP 502") {
		t.Fatalf("retry not reported:\n%s", out.String())
	}
	if !strings.Contains(s.out.String(), "::warning::reading refs/placet/100-1-555 failed, retrying") {
		t.Fatalf("runner retry not reported:\n%s", s.out.String())
	}
}

// An artifact that never becomes downloadable is named, once while waiting
// and in the timeout.
func TestArtifactNeverDownloadable(t *testing.T) {
	s := newSetup(t)
	s.prepare(t, "keystore")
	s.gh.fail = map[string][]error{}
	for range 1000 {
		s.gh.fail["ArtifactFile"] = append(s.gh.fail["ArtifactFile"], apiError(404))
	}
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	o := opts
	o.Timeout = 50 * time.Millisecond
	err := deliver.Deliver(context.Background(), deps, o)
	if err == nil || !strings.Contains(err.Error(), "artifact placet-request-555 was listed, but could not be downloaded within") {
		t.Fatalf("got %v", err)
	}
	if n := strings.Count(out.String(), "is listed, but not downloadable yet"); n != 1 {
		t.Fatalf("said %d times:\n%s", n, out.String())
	}
}

// GitHub can list an artifact before its archive is downloadable (404 for
// a moment). Neither the request nor the acknowledgement fails the
// delivery for that: deliver looks again at the next poll.
func TestDeliveryWaitsForArtifactsToBeDownloadable(t *testing.T) {
	s := newSetup(t)
	s.gh.fail = map[string][]error{"ArtifactFile": {apiError(404)}}
	prep := s.prepare(t, "keystore")
	var wg sync.WaitGroup
	var waitErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
		waitErr = err
		if err == nil {
			ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
			// The acknowledgement answers 404 once, too.
			s.gh.mu.Lock()
			s.gh.fail["ArtifactFile"] = append(s.gh.fail["ArtifactFile"], apiError(404))
			s.gh.mu.Unlock()
			s.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
	}()
	deps := s.deps(t)
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	wg.Wait()
	if waitErr != nil {
		t.Fatal(waitErr)
	}
	if !strings.Contains(out.String(), "confirmed receipt at 20") || !strings.Contains(out.String(), " UTC.") {
		t.Fatalf("no confirmation:\n%s", out.String())
	}
	s.gh.mu.Lock()
	left := len(s.gh.fail["ArtifactFile"])
	s.gh.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d planned 404s were not reached", left)
	}
}

func TestDeliveryStopsOnFinalErrors(t *testing.T) {
	s := newSetup(t)
	s.gh.fail = map[string][]error{"Artifacts": {apiError(404)}}
	s.prepare(t, "keystore")
	err := deliver.Deliver(context.Background(), s.deps(t), opts)
	if err == nil || !strings.Contains(err.Error(), "list the run's artifacts: HTTP 404") {
		t.Fatalf("got %v", err)
	}

	s = newSetup(t)
	s.gh.fail = map[string][]error{"RefBlob": {apiError(403)}}
	prep := s.prepare(t, "keystore")
	_, err = runner.Wait(context.Background(), s.renv, wait(prep.Dir, time.Second))
	if err == nil || !strings.Contains(err.Error(), "read refs/placet/100-1-555: HTTP 403") {
		t.Fatalf("got %v", err)
	}
}

// When the deadline passes during an outage, the message says so.
func TestRunnerTimeoutNamesLastError(t *testing.T) {
	s := newSetup(t)
	var errs []error
	for range 1000 {
		errs = append(errs, apiError(502))
	}
	s.gh.fail = map[string][]error{"RefBlob": errs}
	prep := s.prepare(t, "keystore")
	_, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 50*time.Millisecond))
	if err == nil || !strings.Contains(err.Error(), "no delivery within 50ms (last error: HTTP 502") {
		t.Fatalf("got %v", err)
	}
}

// receiveInBackground plays the runner side of one prepared job and
// returns a function that waits for it.
func (s *setup) receiveInBackground(t *testing.T, prep *runner.PrepareResult) func() error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		res, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 5*time.Second))
		if err == nil {
			ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
			s.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
		done <- err
	}()
	return func() error { return <-done }
}

// A payload ref left over from an interrupted delivery is replaced after
// asking.
func TestDeliverReplacesStaleRef(t *testing.T) {
	s := newSetup(t)
	stale, _ := s.gh.CreateBlob([]byte("left over"))
	if err := s.gh.CreateRef("placet/100-1-555", stale); err != nil {
		t.Fatal(err)
	}
	prep := s.prepare(t, "keystore")
	deps := s.deps(t)
	var asked []string
	deps.Confirm = func(q string) (bool, error) { asked = append(asked, q); return true, nil }
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	// The runner would read the stale ref first and refuse it; start it
	// once the ref has been replaced.
	errc := make(chan error, 1)
	go func() { errc <- deliver.Deliver(context.Background(), deps, opts) }()
	for {
		s.gh.mu.Lock()
		sha := s.gh.refs["placet/100-1-555"]
		s.gh.mu.Unlock()
		if sha != "" && sha != stale {
			break
		}
		select {
		case err := <-errc:
			t.Fatalf("deliver ended early: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	waitDone := s.receiveInBackground(t, prep)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if err := waitDone(); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || !strings.Contains(asked[1], "exists already") || !strings.Contains(out.String(), "Replaced the old refs/placet/100-1-555") {
		t.Fatalf("asked %q\n%s", asked, out.String())
	}
}

func TestDeclinedJobIsNamed(t *testing.T) {
	s := newSetup(t)
	s.prepare(t, "keystore")
	deps := s.deps(t)
	deps.Confirm = func(string) (bool, error) { return false, nil }
	err := deliver.Deliver(context.Background(), deps, opts)
	if err == nil || !strings.Contains(err.Error(), "you declined job \"sign\" of run 100, nothing was delivered. It still waits") {
		t.Fatalf("got %v", err)
	}
}

func TestDeliverKeepsStaleRefWhenDeclined(t *testing.T) {
	s := newSetup(t)
	stale, _ := s.gh.CreateBlob([]byte("left over"))
	_ = s.gh.CreateRef("placet/100-1-555", stale)
	s.prepare(t, "keystore")
	deps := s.deps(t)
	deps.Confirm = func(q string) (bool, error) { return !strings.Contains(q, "exists already"), nil }
	err := deliver.Deliver(context.Background(), deps, opts)
	if err == nil || !strings.Contains(err.Error(), "nothing was delivered") {
		t.Fatalf("got %v", err)
	}
	if s.gh.refs["placet/100-1-555"] != stale {
		t.Fatal("replaced the ref after a no")
	}
}

// One refused matrix leg does not keep the other from its secrets.
func TestDeliverOtherLegsAfterAFailure(t *testing.T) {
	s := newSetup(t)
	var err error
	s.set, err = profiles.Parse(strings.NewReader(strings.Replace(deliveryFile, "job:         sign", "job:         sign (arm64)", 1)))
	if err != nil {
		t.Fatal(err)
	}
	s.gh.jobs = map[int64]github.Job{
		601: {ID: 601, RunID: 100, RunAttempt: 1, Status: "in_progress", Name: "sign (amd64)"}, // no profile
		602: {ID: 602, RunID: 100, RunAttempt: 1, Status: "in_progress", Name: "sign (arm64)"},
	}
	s.iss.setCheckRun("601")
	s.prepare(t, "keystore")
	s.iss.setCheckRun("602")
	prep := s.prepare(t, "keystore")
	done := s.receiveInBackground(t, prep)
	err = deliver.Deliver(context.Background(), s.deps(t), opts)
	if err == nil || !strings.Contains(err.Error(), `check run 601: no profile in .placet/delivery for job "sign (amd64)"`) {
		t.Fatalf("got %v", err)
	}
	if err := done(); err != nil {
		t.Fatalf("the valid leg was not served: %v", err)
	}
}

// deliver stops waiting when the job it delivered to has ended.
func TestDeliverStopsWhenJobEnds(t *testing.T) {
	s := newSetup(t)
	s.prepare(t, "keystore")
	go func() {
		for len(s.refsEver()) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		s.gh.mu.Lock()
		j := s.gh.jobs[555]
		j.Status = "completed"
		s.gh.jobs[555] = j
		s.gh.mu.Unlock()
	}()
	err := deliver.Deliver(context.Background(), s.deps(t), opts)
	if err == nil || !strings.Contains(err.Error(), `job "sign" is completed and did not confirm receipt`) {
		t.Fatalf("got %v", err)
	}
	if len(s.gh.refs) != 0 {
		t.Fatal("payload ref left behind")
	}
}

func TestDeliverStopsWhenRunEnds(t *testing.T) {
	s := newSetup(t)
	go func() {
		time.Sleep(30 * time.Millisecond)
		s.gh.mu.Lock()
		s.gh.run.Status = "completed"
		s.gh.mu.Unlock()
	}()
	d := s.deps(t)
	err := deliver.Deliver(context.Background(), d, deliver.Options{RunID: 100, Timeout: 5 * time.Second, Interval: 10 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "run 100 ended (completed) without asking for secrets") {
		t.Fatalf("got %v", err)
	}
}

func TestDeliverCancelSaysWhatWasLeft(t *testing.T) {
	s := newSetup(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	err := deliver.Deliver(ctx, s.deps(t), opts)
	if err == nil || err.Error() != "stopped (Ctrl-C), nothing was delivered" {
		t.Fatalf("got %v", err)
	}
}

// A request artifact that does not parse is skipped, not fatal.
func TestDeliverSkipsUnparsableRequest(t *testing.T) {
	s := newSetup(t)
	s.gh.upload(delivery.RequestArtifact("999"), map[string][]byte{delivery.RequestFile: []byte("garbage")})
	prep := s.prepare(t, "keystore")
	done := s.receiveInBackground(t, prep)
	deps := s.deps(t)
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Ignoring artifact placet-request-999") {
		t.Fatalf("%s", out.String())
	}
}

// The Environment is approved only for runs a profile could serve.
func TestDeliverDoesNotApproveRunsNoProfileAllows(t *testing.T) {
	for name, tc := range map[string]struct {
		branch, event, env string
		want               string
	}{
		"branch":       {"main", "push", "release", "no profile in .placet/delivery allows .github/workflows/release.yml on main"},
		"pull request": {"v1.2.3", "pull_request", "release", "started by pull_request"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			s.gh.run.HeadBranch, s.gh.run.Event = tc.branch, tc.event
			s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: tc.env, CanApprove: true}}
			deps := s.deps(t)
			deps.Confirm = func(q string) (bool, error) { t.Fatalf("asked %q", q); return false, nil }
			o := opts
			o.RunID = 100
			err := deliver.Deliver(context.Background(), deps, o)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(s.gh.approved) != 0 {
				t.Fatalf("got %v, approved %v", err, s.gh.approved)
			}
		})
	}
}

// fakeClock makes waits instant: Sleep moves Now forward.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

// withClock makes deps wait on a fake clock that starts at the issuer's
// token time, so the tokens stay valid.
func withClock(deps deliver.Deps) deliver.Deps {
	c := &fakeClock{now: time.Now()}
	deps.Now, deps.Sleep = c.Now, c.Sleep
	return deps
}

func TestDeliverPicksTheRun(t *testing.T) {
	t.Run("inactive --run", func(t *testing.T) {
		s := newSetup(t)
		s.gh.run.Status = "completed"
		err := deliver.Deliver(context.Background(), s.deps(t), deliver.Options{RunID: 100, Timeout: time.Second})
		if err == nil || err.Error() != "run 100 is completed, not waiting or in progress" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no candidate", func(t *testing.T) {
		s := newSetup(t)
		s.gh.run.Path = ".github/workflows/ci.yml"
		err := deliver.Deliver(context.Background(), withClock(s.deps(t)), opts)
		if err == nil || !strings.Contains(err.Error(), "no run of a workflow in .placet/delivery started within 5 seconds (pass --run, or --tag to follow a release)") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("several candidates", func(t *testing.T) {
		s := newSetup(t)
		other := s.gh.run
		other.ID, other.HeadBranch = 101, "v1.2.4"
		s.gh.otherRuns = []github.Run{other, {ID: 102, Path: ".github/workflows/ci.yml", Status: "queued"}}
		err := deliver.Deliver(context.Background(), s.deps(t), opts)
		if err == nil || !strings.Contains(err.Error(), "several runs are active") ||
			!strings.Contains(err.Error(), "100  .github/workflows/release.yml  v1.2.3") ||
			!strings.Contains(err.Error(), "101  .github/workflows/release.yml  v1.2.4") || strings.Contains(err.Error(), "102") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestDeliverTimeouts(t *testing.T) {
	t.Run("no request", func(t *testing.T) {
		s := newSetup(t)
		err := deliver.Deliver(context.Background(), withClock(s.deps(t)), opts)
		if err == nil || !strings.Contains(err.Error(), "the run asked for no secrets within 5 seconds") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no acknowledgement", func(t *testing.T) {
		s := newSetup(t)
		s.prepare(t, "keystore")
		err := deliver.Deliver(context.Background(), withClock(s.deps(t)), opts)
		if err == nil || !strings.Contains(err.Error(), "the run did not confirm within 5 seconds") {
			t.Fatalf("got %v", err)
		}
		if len(s.refsEver()) != 1 || len(s.gh.refs) != 0 {
			t.Fatalf("refs ever %v, left %v", s.refsEver(), s.gh.refs)
		}
	})
}

// Requests that were acknowledged already, or whose artifact expired, are
// not served again.
func TestDeliverSkipsDoneRequests(t *testing.T) {
	for name, mark := range map[string]func(s *setup){
		"acknowledged": func(s *setup) {
			s.gh.upload(delivery.AckArtifact("555"), map[string][]byte{delivery.AckFile: []byte("{}")})
		},
		"expired": func(s *setup) {
			s.gh.mu.Lock()
			s.gh.artifacts[0].expired = true
			s.gh.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			s.prepare(t, "keystore")
			mark(s)
			err := deliver.Deliver(context.Background(), withClock(s.deps(t)), opts)
			if err == nil || !strings.Contains(err.Error(), "asked for no secrets") || len(s.refsEver()) != 0 {
				t.Fatalf("got %v, refs %v", err, s.refsEver())
			}
		})
	}
}

// The maintainer side prints names and sizes, never values.
func TestDeliverPrintsNoSecretValues(t *testing.T) {
	s := newSetup(t)
	prep := s.prepare(t, "keystore", "keystore-password")
	done := s.receiveInBackground(t, prep)
	deps := s.deps(t)
	out := &bytes.Buffer{}
	deps.Out = &syncWriter{w: out}
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "keystore-password") {
		t.Fatalf("names missing:\n%s", out.String())
	}
	if strings.Contains(out.String(), "s3cret") || bytes.Contains(out.Bytes(), []byte{0x00, 0x01, 0xfe}) {
		t.Fatalf("a secret value was printed:\n%s", out.String())
	}
}

// Any job of the run can upload artifacts by the names placet uses. One
// without the expected file is skipped, on both sides of the delivery.
func TestDeliverSkipsArtifactsWithoutTheFile(t *testing.T) {
	s := newSetup(t)
	other := map[string][]byte{"other.txt": []byte("x")}
	s.gh.upload(delivery.RequestArtifact("999"), other)
	prep := s.prepare(t, "keystore")
	done := make(chan error, 1)
	go func() {
		for len(s.refsEver()) == 0 {
			time.Sleep(time.Millisecond)
		}
		s.gh.upload(delivery.AckArtifact("555"), other)
		done <- s.receiveInBackground(t, prep)()
	}()
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Ignoring artifact placet-request-999: unusable artifact", "Ignoring acknowledgement artifact"} {
		if strings.Count(out.String(), want) != 1 {
			t.Errorf("want %q once:\n%s", want, out.String())
		}
	}
}

// Following a tag, such an artifact does not keep the run's jobs waiting.
func TestFollowSkipsArtifactsWithoutTheFile(t *testing.T) {
	s := newSetup(t)
	s.gh.upload(delivery.RequestArtifact("999"), map[string][]byte{"other.txt": []byte("x")})
	deps := s.deps(t)
	done := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")
	go func() {
		if done() == nil {
			s.endRun(100)
		}
	}()
	if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
		t.Fatal(err)
	}
	if len(s.refsEver()) != 1 {
		t.Fatalf("refs %v", s.refsEver())
	}
}

// Text from an artifact cannot control the terminal or fake a line.
func TestDeliverPrintsNoControlCharacters(t *testing.T) {
	s := newSetup(t)
	prep := s.prepare(t, "keystore")
	forged, _ := json.Marshal(delivery.Ack{Format: 2, Nonce: "guess", Binding: delivery.Binding{
		RunID: "\x1b[2J\nDelivered: job \"sign\" confirmed receipt.", RunAttempt: "1", CheckRunID: "555",
	}})
	done := make(chan error, 1)
	go func() {
		for len(s.refsEver()) == 0 {
			time.Sleep(time.Millisecond)
		}
		s.gh.upload(delivery.AckArtifact("555"), map[string][]byte{delivery.AckFile: forged})
		done <- s.receiveInBackground(t, prep)()
	}()
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Ignoring acknowledgement artifact") {
		t.Fatalf("not reported:\n%s", out.String())
	}
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "\nDelivered: job \"sign\" confirmed") {
		t.Fatalf("control characters printed: %q", out.String())
	}
}

// An acknowledgement that is there before deliver served the job hides the
// request; deliver says so instead of only timing out.
func TestDeliverReportsRequestsWithAnAcknowledgement(t *testing.T) {
	s := newSetup(t)
	s.prepare(t, "keystore")
	s.gh.upload(delivery.AckArtifact("555"), map[string][]byte{delivery.AckFile: []byte("{}")})
	deps := withClock(s.deps(t))
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	if err := deliver.Deliver(context.Background(), deps, opts); err == nil {
		t.Fatal("delivered")
	}
	if strings.Count(out.String(), "Skipping the request of check run 555") != 1 {
		t.Fatalf("want it said once:\n%s", out.String())
	}
}

// rateLimited is GitHub's answer when the rate limit resets after d.
func rateLimited(d time.Duration) error {
	h := http.Header{}
	h.Set("Retry-After", strconv.Itoa(int(d.Seconds())))
	return &api.HTTPError{StatusCode: http.StatusTooManyRequests, Message: "rate limit", Headers: h}
}

func repeat(err error, n int) []error {
	out := make([]error, n)
	for i := range out {
		out[i] = err
	}
	return out
}

// A rate limit that resets after the timeout does not stretch the wait.
func TestRateLimitDoesNotOutlastTheTimeout(t *testing.T) {
	long := rateLimited(50 * time.Minute)
	limits := opts
	limits.Timeout = 15 * time.Minute

	t.Run("deliver", func(t *testing.T) {
		s := newSetup(t)
		s.gh.fail = map[string][]error{"Artifacts": repeat(long, 10)}
		deps := s.deps(t)
		clock := &fakeClock{now: time.Now()}
		deps.Now, deps.Sleep = clock.Now, clock.Sleep
		out := &syncWriter{w: &bytes.Buffer{}}
		deps.Out = out
		start := clock.Now()
		err := deliver.Deliver(context.Background(), deps, limits)
		if err == nil || !strings.Contains(err.Error(), "within 15 minutes (last error:") {
			t.Fatalf("got %v", err)
		}
		if took := clock.Now().Sub(start); took != limits.Timeout {
			t.Fatalf("took %s", took)
		}
		if !strings.Contains(out.String(), "GitHub API error, retrying in 15 minutes:") {
			t.Fatalf("the wait is not reported:\n%s", out.String())
		}
	})
	for name, atStart := range map[string]bool{"follow": false, "follow, first look": true} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			deps := s.deps(t)
			limited := map[string][]error{"CommitRuns": repeat(long, 10)}
			want := "started for v1.2.3 within 15 minutes"
			if atStart {
				s.gh.fail = limited
				want = "the runs of v1.2.3 could not be listed within 15 minutes (last error:"
				deps.Confirm = func(string) (bool, error) { t.Error("asked without knowing the runs"); return false, nil }
			} else {
				deps.Confirm = func(string) (bool, error) {
					s.gh.mu.Lock()
					defer s.gh.mu.Unlock()
					s.gh.fail = limited
					return true, nil
				}
			}
			clock := &fakeClock{now: time.Now()}
			deps.Now, deps.Sleep = clock.Now, clock.Sleep
			start := clock.Now()
			follow := limits
			follow.Tag, follow.FollowTimeout, follow.ScanInterval = "v1.2.3", 2*time.Hour, 10*time.Second
			err := deliver.Deliver(context.Background(), deps, follow)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v", err)
			}
			if took := clock.Now().Sub(start); took != limits.Timeout {
				t.Fatalf("took %s", took)
			}
		})
	}
	t.Run("receive", func(t *testing.T) {
		s := newSetup(t)
		s.gh.fail = map[string][]error{"RefBlob": repeat(long, 10)}
		prep := s.prepare(t, "keystore")
		clock := &fakeClock{now: time.Now()}
		s.renv.Now, s.renv.Sleep = clock.Now, clock.Sleep
		start := clock.Now()
		_, err := runner.Wait(context.Background(), s.renv, wait(prep.Dir, 15*time.Minute))
		if err == nil || !strings.Contains(err.Error(), "no delivery within 15m0s (last error:") {
			t.Fatalf("got %v", err)
		}
		if took := clock.Now().Sub(start); took != 15*time.Minute {
			t.Fatalf("took %s", took)
		}
		if !strings.Contains(s.out.String(), "failed, retrying in 15m0s:") {
			t.Fatalf("the wait is not reported:\n%s", s.out.String())
		}
	})
}

// An Environment that comes up while deliver waits is approved, and a
// temporary error meanwhile does not end the wait or ask twice.
func TestDeliverApprovesWhileWaiting(t *testing.T) {
	s := newSetup(t)
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	var asked []string
	deps.Confirm = func(q string) (bool, error) { asked = append(asked, q); return true, nil }
	received := make(chan error, 1)
	go func() {
		for !strings.Contains(out.String(), "for the run to ask for secrets") {
			time.Sleep(time.Millisecond)
		}
		s.gh.mu.Lock()
		s.gh.fail = map[string][]error{"ApproveDeployment": {apiError(502)}}
		s.gh.pending = []github.PendingDeployment{
			{EnvironmentID: 8, EnvironmentName: "docs", CanApprove: true},
			{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true},
		}
		s.gh.mu.Unlock()
		for s.approvals() == 0 {
			time.Sleep(time.Millisecond)
		}
		received <- s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")()
	}()
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if err := <-received; err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || !strings.HasPrefix(asked[0], "Approve the deployment of run 100 to environment release") {
		t.Fatalf("asked %q", asked)
	}
	if fmt.Sprint(s.gh.approved) != "[7]" || strings.Count(out.String(), "Not approving environment docs: no profile") != 1 {
		t.Fatalf("approved %v\n%s", s.gh.approved, out.String())
	}
}

// Runs on a ref no profile allows are not picked, and named once.
func TestDeliverSkipsRunsOnOtherRefs(t *testing.T) {
	s := newSetup(t)
	other := s.gh.run
	s.gh.run.ID, s.gh.run.HeadBranch = 101, "main"
	s.gh.otherRuns = []github.Run{other}
	done := s.receiveInBackground(t, s.prepare(t, "keystore"))
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "Skipping run 101: no profile in .placet/delivery allows .github/workflows/release.yml on main.") != 1 {
		t.Fatalf("%s", out.String())
	}
}

// pull_request_target runs on the base branch, so its ref can fit a profile
// although the job may build a stranger's code.
func TestDeliverRefusesPullRequestTarget(t *testing.T) {
	s := newSetup(t)
	base := s.iss.claims
	s.iss.claims = func(aud string) map[string]any {
		c := base(aud)
		c["event_name"] = "pull_request_target"
		return c
	}
	s.prepare(t, "keystore")
	deps := s.deps(t)
	deps.Confirm = func(q string) (bool, error) { t.Errorf("asked %q", q); return false, nil }
	err := deliver.Deliver(context.Background(), deps, opts)
	if err == nil || !strings.Contains(err.Error(), "started by pull_request_target: pull request runs get no secrets") || len(s.refsEver()) != 0 {
		t.Fatalf("got %v, refs %v", err, s.refsEver())
	}
}

func (s *setup) refsLeft() map[string]string {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	return maps.Clone(s.gh.refs)
}

// waitForRef returns once a payload ref was published.
func (s *setup) waitForRef() {
	for len(s.refsEver()) == 0 {
		time.Sleep(time.Millisecond)
	}
}

// Ctrl-C while a job has not confirmed yet removes the published payload.
func TestDeliverCancelRemovesThePayloadRef(t *testing.T) {
	for name, o := range map[string]deliver.Options{"one run": opts, "tag": followOpts} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			s.prepare(t, "keystore")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { s.waitForRef(); cancel() }()
			err := deliver.Deliver(ctx, s.deps(t), o)
			if !errors.Is(err, deliver.ErrStopped) || !strings.Contains(err.Error(), "the payload ref was removed") {
				t.Fatalf("got %v", err)
			}
			if left := s.refsLeft(); len(left) != 0 {
				t.Fatalf("refs left: %v", left)
			}
		})
	}
}

func TestDeliverReportsARefItCouldNotDelete(t *testing.T) {
	s := newSetup(t)
	s.gh.fail = map[string][]error{"DeleteRef": {apiError(403)}}
	done := s.receiveInBackground(t, s.prepare(t, "keystore"))
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	if err := deliver.Deliver(context.Background(), deps, opts); err == nil {
		t.Fatal("a ref that stays behind is not reported")
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Could not delete refs/placet/100-1-555: HTTP 403") {
		t.Fatalf("%s", out.String())
	}
}

// GitHub created the ref, but its answer got lost: the delivery goes on.
func TestDeliverFindsARefWhoseAnswerWasLost(t *testing.T) {
	s := newSetup(t)
	s.gh.loseAnswer = true
	s.gh.fail = map[string][]error{"CreateRef": {apiError(502)}}
	done := s.receiveInBackground(t, s.prepare(t, "keystore"))
	if err := deliver.Deliver(context.Background(), s.deps(t), opts); err != nil {
		t.Fatal(err)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if left := s.refsLeft(); len(left) != 0 {
		t.Fatalf("refs left: %v", left)
	}
}

// A maintainer who stops does not remove the payload another one has put in
// place of theirs.
func TestDeliverLeavesAnotherDeliverysRef(t *testing.T) {
	s := newSetup(t)
	s.prepare(t, "keystore")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		s.waitForRef()
		s.gh.mu.Lock()
		s.gh.refs["placet/100-1-555"] = "another"
		s.gh.mu.Unlock()
		cancel()
	}()
	if err := deliver.Deliver(ctx, s.deps(t), opts); !errors.Is(err, deliver.ErrStopped) {
		t.Fatalf("got %v", err)
	}
	if left := s.refsLeft(); left["placet/100-1-555"] != "another" {
		t.Fatalf("refs left: %v", left)
	}
}

// GitHub replaces its signing key while deliver runs: the keys are fetched
// again once, and the next job is served.
func TestFollowSurvivesAKeyRotation(t *testing.T) {
	s := newSetup(t)
	s.twoRuns(t)
	deps := s.deps(t)
	var fetched atomic.Int32
	keys := deps.KeySet
	deps.KeySet = func(ctx context.Context) (oidc.KeySet, error) { fetched.Add(1); return keys(ctx) }
	errc := make(chan error, 1)
	go func() { errc <- deliver.Deliver(context.Background(), deps, followOpts) }()
	if err := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")(); err != nil {
		t.Fatal(err)
	}
	fresh, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s.iss.key = fresh
	if err := s.startJob(t, job{"101", "1", "556", ".github/workflows/second.yml"}, "keystore")(); err != nil {
		t.Fatal(err)
	}
	s.endRun(100)
	s.endRun(101)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if n := fetched.Load(); n != 2 {
		t.Fatalf("fetched the keys %d times, want 2", n)
	}
}
