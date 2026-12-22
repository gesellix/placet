package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/identity"
)

func TestSplitNames(t *testing.T) {
	got := strings.Join(splitNames([]string{"a b", "c,d", "e\nf"}), "|")
	if got != "a|b|c|d|e|f" {
		t.Fatal(got)
	}
}

func TestSetOutputs(t *testing.T) {
	out := filepath.Join(t.TempDir(), "output")
	if err := os.WriteFile(out, []byte("x=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"GITHUB_OUTPUT": out}
	env := &Env{Getenv: func(k string) string { return vars[k] }}
	cmd := &cobra.Command{}
	if err := env.setOutputs(cmd, "dir", "/dev/shm/placet-1", "artifact", "a"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if string(b) != "x=1\ndir=/dev/shm/placet-1\nartifact=a\n" {
		t.Fatalf("%q", b)
	}
	if err := env.setOutputs(cmd, "dir", "a\nb=c"); err == nil {
		t.Fatal("accepted a line break")
	}

	vars["GITHUB_OUTPUT"] = ""
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	if err := env.setOutputs(cmd, "k", "v"); err != nil || buf.String() != "k=v\n" {
		t.Fatalf("%q %v", buf.String(), err)
	}
}

// recordingTransport answers every API request with {} and records the
// paths and the token.
type recordingTransport struct {
	mu    sync.Mutex
	paths []string
	auth  []string
}

func (rt *recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.paths = append(rt.paths, r.Method+" "+r.URL.EscapedPath())
	rt.auth = append(rt.auth, r.Header.Get("Authorization"))
	rt.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"id": 1}`)), Request: r}, nil
}

const profileFile = `format: 1

[release]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     t
`

// newDeliverUser sets up a repository with alice as maintainer, a secret
// and a delivery profile.
func newDeliverUser(t *testing.T) *user {
	t.Helper()
	alice := newUser(t, "alice", t.TempDir())
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.answer(pass)
	alice.mustRun("v", "vault", "add", "t")
	if err := os.WriteFile(filepath.Join(alice.repo, ConfigDir, "delivery"), []byte(profileFile), 0o600); err != nil {
		t.Fatal(err)
	}
	return alice
}

func TestDeliverWiring(t *testing.T) {
	alice := newDeliverUser(t)
	rt := &recordingTransport{}
	var deps deliver.Deps
	var opts deliver.Options
	var out bytes.Buffer
	env := &Env{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, Prompter: alice.prompter,
		Identity: func() (identity.Paths, error) { return alice.paths, nil },
		Getwd:    func() (string, error) { return alice.repo, nil },
		Getenv:   func(string) string { return "" },
		APIClient: func(token string) (*github.Client, error) {
			if token != "" {
				t.Errorf("deliver used token %q, not the gh login", token)
			}
			return github.NewClientWithTransport("gh-login", rt)
		},
		Deliver: func(_ context.Context, d deliver.Deps, o deliver.Options) error {
			deps, opts = d, o
			return nil
		},
	}
	run := func(args ...string) {
		t.Helper()
		cmd := NewRootCommand(env)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
	}

	run("deliver", "--repo", "o/r")
	if opts.RunID != 0 || opts.Tag != "" || opts.Yes || opts.Timeout != 15*time.Minute || opts.Interval != 3*time.Second ||
		opts.FollowTimeout != 2*time.Hour || opts.ScanInterval != 10*time.Second || opts.KeepUnlocked != 30*time.Minute {
		t.Fatalf("default options %+v", opts)
	}
	if len(deps.Profiles.Profiles()) != 1 || deps.Maintainers == nil || deps.Vault == nil || deps.Local == nil || deps.Out == nil || deps.KeepAwake == nil || deps.Forget == nil || deps.Limited == nil {
		t.Fatalf("deps %+v", deps)
	}

	if !strings.HasPrefix(out.String(), "placet dev, repository o/r, as alice (signing key placet-sig1:") {
		t.Fatalf("output %q", out.String())
	}

	// The identity is unlocked once for both uses.
	alice.answer(pass)
	if _, err := deps.Identity(); err != nil {
		t.Fatal(err)
	}
	if s, err := deps.Signer(); err != nil || s.Login != "alice" {
		t.Fatalf("signer %+v %v", s, err)
	}
	// It stays unlocked (in locked memory) for further uses ...
	if _, err := deps.Identity(); err != nil {
		t.Fatal(err)
	}
	if err := deps.Limited(); err != nil {
		t.Logf("memory not locked here: %v", err)
	}
	// ... until deliver forgets it: then the passphrase is asked again.
	deps.Forget()
	deps.Forget()
	alice.answer(pass)
	if _, err := deps.Identity(); err != nil {
		t.Fatal(err)
	}

	// The GitHub calls go to the repository from --repo.
	if _, err := deps.GitHub.Run(5); err != nil {
		t.Fatal(err)
	}
	if _, err := deps.GitHub.RepoID(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(rt.paths, ",") != "GET /repos/o/r/actions/runs/5,GET /repos/o/r" {
		t.Fatalf("paths %v", rt.paths)
	}

	// Without a terminal, the confirmation says how to skip it.
	alice.prompter.noTerminal = true
	if _, err := deps.Confirm("ok?"); err == nil || !strings.HasSuffix(err.Error(), "(pass --yes)") {
		t.Fatalf("got %v", err)
	}

	run("deliver", "--repo", "o/r", "--run", "42", "--yes", "--timeout", "2m", "--interval", "7s")
	if opts.RunID != 42 || !opts.Yes || opts.Timeout != 2*time.Minute || opts.Interval != 7*time.Second {
		t.Fatalf("options %+v", opts)
	}

	run("deliver", "--repo", "o/r", "--tag", "v1.2.3", "--follow-timeout", "30m")
	if opts.Tag != "v1.2.3" || opts.RunID != 0 || opts.FollowTimeout != 30*time.Minute {
		t.Fatalf("options %+v", opts)
	}
	if _, err := alice.run("", "deliver", "--repo", "o/r", "--tag", "v1", "--run", "4"); err == nil || !strings.Contains(err.Error(), "exclude each other") {
		t.Fatalf("got %v", err)
	}

	// The commit and its runs are read from the repository from --repo.
	rt.paths = nil
	_, _ = deps.GitHub.TagCommit("v1.2.3")
	_, _ = deps.GitHub.CommitRuns("abc")
	if len(rt.paths) != 2 || rt.paths[0] != "GET /repos/o/r/commits/refs%2Ftags%2Fv1.2.3" || !strings.HasPrefix(rt.paths[1], "GET /repos/o/r/actions/runs") {
		t.Fatalf("paths %v", rt.paths)
	}
}

func TestDeliverWithoutProfiles(t *testing.T) {
	alice := newDeliverUser(t)
	if err := os.Remove(filepath.Join(alice.repo, ConfigDir, "delivery")); err != nil {
		t.Fatal(err)
	}
	_, err := alice.run("", "deliver", "--repo", "o/r")
	if err == nil || !strings.Contains(err.Error(), "add a profile for the job that receives secrets") {
		t.Fatalf("got %v", err)
	}
}

func TestRunnerEnvWiring(t *testing.T) {
	rt := &recordingTransport{}
	vars := map[string]string{"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "job-token"}
	var tokens []string
	env := &Env{
		Getenv: func(k string) string { return vars[k] },
		APIClient: func(token string) (*github.Client, error) {
			tokens = append(tokens, token)
			return github.NewClientWithTransport(token, rt)
		},
	}
	renv := env.runnerEnv(&cobra.Command{})
	if renv.Getenv("GITHUB_TOKEN") != "job-token" || renv.HTTP == nil || renv.HTTP.Timeout == 0 {
		t.Fatal("runner env not wired")
	}
	gh, err := renv.GitHub()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = gh.FileAt(".placet/maintainers", "abc") // only the request matters
	if len(rt.paths) != 1 || rt.paths[0] != "GET /repos/o/r/contents/.placet/maintainers" || tokens[0] != "job-token" {
		t.Fatalf("paths %v, tokens %v", rt.paths, tokens)
	}

	for name, v := range map[string]map[string]string{
		"no token": {"GITHUB_REPOSITORY": "o/r"},
		"bad repo": {"GITHUB_REPOSITORY": "nonsense", "GITHUB_TOKEN": "x"},
	} {
		vars = v
		if _, err := renv.GitHub(); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	vars = map[string]string{"GITHUB_REPOSITORY": "o/r"}
	if _, err := renv.GitHub(); err == nil || !strings.Contains(err.Error(), "is GITHUB_TOKEN passed to the step?") {
		t.Fatalf("got %v", err)
	}
}

func TestReceivePrepareValidatesNamesFirst(t *testing.T) {
	env := &Env{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard, Prompter: &fixedPrompter{},
		Getenv: func(string) string { return "" }}
	cmd := NewRootCommand(env)
	cmd.SetArgs([]string{"receive", "prepare", "bad/name"})
	err := cmd.Execute()
	// The name is refused before the OIDC token is asked for.
	if err == nil || strings.Contains(err.Error(), "OIDC") {
		t.Fatalf("got %v", err)
	}
}
