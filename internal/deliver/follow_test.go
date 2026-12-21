package deliver_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/runner"
)

var followOpts = deliver.Options{Tag: "v1.2.3", Timeout: 5 * time.Second, Interval: 10 * time.Millisecond, FollowTimeout: 30 * time.Second}

const secondProfile = `
[second]
workflow:    .github/workflows/second.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     keystore
`

// envFor is the runner environment of a job in another run.
func (s *setup) envFor(runID, attempt string) *runner.Env {
	e := *s.renv
	base := s.renv.Getenv
	e.Getenv = func(k string) string {
		switch k {
		case "GITHUB_RUN_ID":
			return runID
		case "GITHUB_RUN_ATTEMPT":
			return attempt
		}
		return base(k)
	}
	return &e
}

// job plays one receiving job: the token it gets names its run, attempt,
// workflow and check run; it publishes its request and waits in the
// background. When it got its secrets, done also ends its run.
type job struct {
	run, attempt, checkRun, workflow string
}

func (s *setup) startJob(t *testing.T, j job, secrets ...string) func() error {
	t.Helper()
	base := s.iss.claims
	s.iss.claims = func(aud string) map[string]any {
		c := base(aud)
		c["run_id"], c["run_attempt"], c["check_run_id"] = j.run, j.attempt, j.checkRun
		c["workflow_ref"] = "o/r/" + j.workflow + "@refs/tags/v1.2.3"
		return c
	}
	defer func() { s.iss.claims = base }()
	env := s.envFor(j.run, j.attempt)
	res, err := runner.Prepare(context.Background(), env, secrets)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(res.RequestDir, delivery.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	s.gh.upload(res.Artifact, map[string][]byte{delivery.RequestFile: body})
	done := make(chan error, 1)
	go func() {
		w, err := runner.Wait(context.Background(), env, wait(res.Dir, 5*time.Second))
		if err == nil {
			ack, _ := os.ReadFile(filepath.Join(w.AckDir, delivery.AckFile))
			s.gh.upload(w.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
		done <- err
	}()
	return func() error { return <-done }
}

func (s *setup) endRun(id int64) {
	s.gh.setRun(id, func(r *github.Run) { r.Status = "completed" })
}

// twoRuns gives the tag a second run with one job, of another workflow.
func (s *setup) twoRuns(t *testing.T) {
	t.Helper()
	var err error
	s.set, err = profiles.Parse(strings.NewReader(deliveryFile + secondProfile))
	if err != nil {
		t.Fatal(err)
	}
	second := s.gh.run
	second.ID, second.Path = 101, ".github/workflows/second.yml"
	s.gh.otherRuns = []github.Run{second}
	s.gh.jobs[556] = github.Job{ID: 556, RunID: 101, RunAttempt: 1, Status: "in_progress", Name: "sign"}
	s.gh.artifactsByRun = true
}

// One approval at the start covers every job of every run of the tag.
func TestFollowServesEveryRunOfTheTag(t *testing.T) {
	s := newSetup(t)
	s.twoRuns(t)
	var mu sync.Mutex
	var asked []string
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	deps.Confirm = func(q string) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, q)
		return true, nil
	}
	first := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore", "keystore-password")
	second := s.startJob(t, job{"101", "1", "556", ".github/workflows/second.yml"}, "keystore")
	go func() {
		if first() == nil {
			s.endRun(100)
		}
	}()
	go func() {
		if second() == nil {
			s.endRun(101)
		}
	}()

	if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(asked) != 1 || !strings.HasPrefix(asked[0], "Deliver these secrets to the jobs of these profiles for commit abc") {
		t.Fatalf("asked %q", asked)
	}
	refs := s.refsEver()
	sort.Strings(refs)
	if strings.Join(refs, ",") != "placet/100-1-555,placet/101-1-556" {
		t.Fatalf("refs %v", refs)
	}
	for _, want := range []string{"[release] .github/workflows/release.yml", "[second] .github/workflows/second.yml", "Following run 100", "Following run 101", "by your approval at the start", "Delivered to 2 job(s) of 2 run(s) of v1.2.3."} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "s3cret") {
		t.Fatal("a secret value was printed")
	}
}

// A run that starts after deliver is picked up; the passphrases are asked
// for, and every secret read once, before any run is there.
func TestFollowWaitsForRunsAndReadsSecretsFirst(t *testing.T) {
	s := newSetup(t)
	s.gh.hideRunsUntil = 3
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	var order []string
	var mu sync.Mutex
	note := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, what)
	}
	runs := func() int { s.gh.mu.Lock(); defer s.gh.mu.Unlock(); return s.gh.commitRunsCalls }
	identity := deps.Identity
	deps.Identity = func() (age.Identity, error) {
		mu.Lock()
		first := !strings.Contains(strings.Join(order, ","), "identity")
		mu.Unlock()
		if first && runs() != 0 {
			t.Error("first unlocked after listing runs")
		}
		note("identity")
		return identity()
	}
	done := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")
	go func() {
		if done() == nil {
			s.endRun(100)
		}
	}()
	deps.Confirm = func(string) (bool, error) {
		if runs() != 0 {
			t.Error("asked after listing runs")
		}
		note("confirm")
		return true, nil
	}
	if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	// The question first, then the identity (once per secret read: the CLI
	// keeps it unlocked), all before any run was listed.
	if len(order) < 2 || order[0] != "confirm" || strings.Count(strings.Join(order, ","), "confirm") != 1 {
		t.Fatalf("order %v", order)
	}
	if !strings.Contains(out.String(), "Waiting up to 5 seconds for a run of .github/workflows/release.yml to start") ||
		!strings.Contains(out.String(), "Read 2 secret(s) once to check them") {
		t.Fatalf("output:\n%s", out.String())
	}
	if len(s.refsEver()) != 1 {
		t.Fatalf("refs %v", s.refsEver())
	}
}

// A re-run is a new attempt: its jobs are asked for one by one.
func TestFollowAsksAgainForANewAttempt(t *testing.T) {
	s := newSetup(t)
	var mu sync.Mutex
	var asked []string
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	deps.Confirm = func(q string) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, q)
		return true, nil
	}
	errc := make(chan error, 1)
	go func() { errc <- deliver.Deliver(context.Background(), deps, followOpts) }()
	// Once deliver has seen attempt 1, the run starts attempt 2.
	for {
		s.gh.mu.Lock()
		seen := s.gh.commitRunsCalls
		s.gh.mu.Unlock()
		if seen >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	s.gh.setRun(100, func(r *github.Run) { r.Attempt = 2 })
	s.gh.mu.Lock()
	s.gh.jobs[555] = github.Job{ID: 555, RunID: 100, RunAttempt: 2, Status: "in_progress", Name: "sign"}
	s.gh.mu.Unlock()
	done := s.startJob(t, job{"100", "2", "555", ".github/workflows/release.yml"}, "keystore")
	if err := done(); err != nil {
		t.Fatal(err)
	}
	s.endRun(100)
	if err := <-errc; err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(asked) != 2 || asked[1] != "Deliver these secrets to this job?" {
		t.Fatalf("asked %q", asked)
	}
	if !strings.Contains(out.String(), "Run 100 started attempt 2") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestFollowRefuses(t *testing.T) {
	t.Run("no profile allows the tag", func(t *testing.T) {
		s := newSetup(t)
		s.gh.tags["release-1"] = "abc"
		o := followOpts
		o.Tag = "release-1"
		err := deliver.Deliver(context.Background(), s.deps(t), o)
		if err == nil || err.Error() != "no profile in .placet/delivery allows refs/tags/release-1" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unknown tag", func(t *testing.T) {
		s := newSetup(t)
		o := followOpts
		o.Tag = "v9.9.9"
		if err := deliver.Deliver(context.Background(), s.deps(t), o); err == nil || !strings.Contains(err.Error(), "read tag v9.9.9") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("declined", func(t *testing.T) {
		s := newSetup(t)
		deps := s.deps(t)
		deps.Confirm = func(string) (bool, error) { return false, nil }
		deps.Identity = func() (age.Identity, error) { t.Error("unlocked after a no"); return nil, errors.New("no") }
		if err := deliver.Deliver(context.Background(), deps, followOpts); err == nil || !strings.Contains(err.Error(), "nothing was delivered") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a secret does not read", func(t *testing.T) {
		s := newSetup(t)
		deps := s.deps(t)
		deps.Identity = func() (age.Identity, error) { return nil, errors.New("wrong passphrase") }
		err := deliver.Deliver(context.Background(), deps, followOpts)
		if err == nil || !strings.Contains(err.Error(), "read keystore: wrong passphrase") || s.gh.commitRunsCalls != 0 {
			t.Fatalf("got %v after %d listings", err, s.gh.commitRunsCalls)
		}
	})
	t.Run("no run starts", func(t *testing.T) {
		s := newSetup(t)
		s.gh.hideRunsUntil = 1 << 30
		err := deliver.Deliver(context.Background(), withClock(s.deps(t)), followOpts)
		if err == nil || !strings.Contains(err.Error(), "no run of a workflow in .placet/delivery started for v1.2.3 within 5 seconds") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("missing secret is only reported", func(t *testing.T) {
		s := newSetup(t)
		var err error
		s.set, err = profiles.Parse(strings.NewReader(deliveryFile + strings.ReplaceAll(secondProfile, "secrets:     keystore", "secrets:     nowhere")))
		if err != nil {
			t.Fatal(err)
		}
		s.gh.hideRunsUntil = 1 << 30
		deps := withClock(s.deps(t))
		out := &syncWriter{w: &bytes.Buffer{}}
		deps.Out = out
		err = deliver.Deliver(context.Background(), deps, followOpts)
		if err == nil || !strings.Contains(err.Error(), "no run") || !strings.Contains(out.String(), "missing   nowhere is in no vault") {
			t.Fatalf("got %v\n%s", err, out.String())
		}
	})
}

// Plain deliver waits for a run that is not listed yet.
func TestDeliverWaitsForARun(t *testing.T) {
	s := newSetup(t)
	s.gh.hideActiveUntil = 3
	prep := s.prepare(t, "keystore")
	done := s.receiveInBackground(t, prep)
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
		t.Fatal(err)
	}
	if err := done(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Waiting up to 5 seconds for a run of a workflow in .placet/delivery to start") {
		t.Fatalf("output:\n%s", out.String())
	}
}

// deliver keeps the computer awake while it runs, and goes on without when
// that is not possible.
func TestDeliverKeepsAwake(t *testing.T) {
	for name, fail := range map[string]bool{"works": false, "unavailable": true} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			prep := s.prepare(t, "keystore")
			done := s.receiveInBackground(t, prep)
			deps := s.deps(t)
			out := &syncWriter{w: &bytes.Buffer{}}
			deps.Out = out
			started, stopped := 0, 0
			deps.KeepAwake = func(string) (func(), error) {
				started++
				if fail {
					return nil, errors.New("no system bus")
				}
				return func() { stopped++ }, nil
			}
			if err := deliver.Deliver(context.Background(), deps, opts); err != nil {
				t.Fatal(err)
			}
			if err := done(); err != nil {
				t.Fatal(err)
			}
			warned := strings.Contains(out.String(), "Cannot keep the computer awake (no system bus)")
			if started != 1 || stopped != map[bool]int{false: 1, true: 0}[fail] || warned != fail {
				t.Fatalf("started %d, stopped %d, warned %v", started, stopped, warned)
			}
		})
	}
}

// Following a tag says what it keeps in memory, warns when memory cannot be
// locked, and forgets the passphrases after KeepUnlocked.
func TestFollowForgetsThePassphrases(t *testing.T) {
	s := newSetup(t)
	s.gh.hideRunsUntil = 1 << 30
	deps := withClock(s.deps(t))
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	forgot := 0
	deps.Forget = func() { forgot++ }
	deps.Limited = func() error { return errors.New("memory could not be locked") }
	o := followOpts
	o.KeepUnlocked = time.Second
	err := deliver.Deliver(context.Background(), deps, o)
	if err == nil || !strings.Contains(err.Error(), "no run") {
		t.Fatalf("got %v", err)
	}
	for _, want := range []string{
		"deliver keeps your identity and the\n      passphrases of local vaults in memory,\n      for up to 1 second (--keep-unlocked), or until it ends:\n",
		"      vault that holds only this project's release secrets.\n\n",
		"Warning: memory protection is limited (memory could not be locked)",
		"Forgot the passphrases after 1 second (--keep-unlocked)",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if forgot != 1 {
		t.Fatalf("forgot %d times", forgot)
	}
}
