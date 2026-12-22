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
	"github.com/gesellix/placet/internal/oidc"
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
	// Following looks at the artifacts every round, but reads each once.
	for id, n := range s.gh.downloads {
		if n != 1 {
			t.Errorf("artifact %d downloaded %d times", id, n)
		}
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
		if first && runs() != 1 {
			t.Error("first unlocked after following began")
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
		if runs() != 1 {
			t.Error("asked before the runs were looked at, or after following began")
		}
		note("confirm")
		return true, nil
	}
	if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	// The question first, then the identity (once per secret read: the CLI
	// keeps it unlocked), all before deliver follows any run.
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
		select {
		case err := <-errc:
			t.Fatalf("deliver ended early: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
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
	if len(asked) != 2 || asked[1] != `Deliver these secrets to job "sign" of run 100?` {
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
		if err == nil || !strings.Contains(err.Error(), "read keystore: wrong passphrase") || s.gh.commitRunsCalls != 1 {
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

// A temporary error before the payload is published leaves the job open: it
// gets its secrets in a later round, without a second question.
func TestFollowTriesAgainAfterATemporaryError(t *testing.T) {
	for name, prepare := range map[string]func(s *setup, deps *deliver.Deps){
		"publishing": func(s *setup, _ *deliver.Deps) {
			s.gh.fail = map[string][]error{"CreateRef": {apiError(502)}}
		},
		"the issuer's keys": func(_ *setup, deps *deliver.Deps) {
			keys, failed := deps.KeySet, false
			deps.KeySet = func(ctx context.Context) (oidc.KeySet, error) {
				if !failed {
					failed = true
					return nil, &oidc.StatusError{URL: "u", Code: 503, Status: "503 Service Unavailable"}
				}
				return keys(ctx)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			deps := s.deps(t)
			out := &syncWriter{w: &bytes.Buffer{}}
			deps.Out = out
			asked := 0
			deps.Confirm = func(string) (bool, error) { asked++; return true, nil }
			prepare(s, &deps)
			done := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")
			go func() {
				if done() == nil {
					s.endRun(100)
				}
			}()
			if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if asked != 1 || strings.Count(out.String(), "(nothing was published, trying again)") != 1 || !strings.Contains(out.String(), "Delivered to 1 job(s)") {
				t.Fatalf("asked %d times\n%s", asked, out.String())
			}
		})
	}
}

// If the run ends before another try worked, the last error is returned.
func TestFollowReportsAJobItCouldNotServe(t *testing.T) {
	s := newSetup(t)
	s.gh.fail = map[string][]error{"CreateRef": repeat(apiError(502), 1000)}
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")
	go func() {
		for !strings.Contains(out.String(), "trying again") {
			time.Sleep(time.Millisecond)
		}
		s.endRun(100)
	}()
	err := deliver.Deliver(context.Background(), deps, followOpts)
	if err == nil || !strings.Contains(err.Error(), "check run 555: publish refs/placet/100-1-555: HTTP 502") {
		t.Fatalf("got %v", err)
	}
}

func (s *setup) waitForApproval() {
	s.gh.setRun(100, func(r *github.Run) { r.Status = "waiting" })
	s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true}}
}

func (s *setup) approvals() int {
	s.gh.mu.Lock()
	defer s.gh.mu.Unlock()
	return len(s.gh.approved)
}

// The approval at the start covers the Environment of the attempt seen
// first; temporary errors do not end the attempts to approve it.
func TestFollowApprovesTheEnvironment(t *testing.T) {
	for _, status := range []string{"waiting", "in_progress"} {
		t.Run(status, func(t *testing.T) {
			s := newSetup(t)
			s.waitForApproval()
			s.gh.setRun(100, func(r *github.Run) { r.Status = status })
			s.gh.fail = map[string][]error{"PendingDeployments": {apiError(502)}, "ApproveDeployment": {apiError(502)}}
			deps := s.deps(t)
			out := &syncWriter{w: &bytes.Buffer{}}
			deps.Out = out
			asked := 0
			deps.Confirm = func(string) (bool, error) { asked++; return true, nil }
			go func() {
				for s.approvals() == 0 {
					time.Sleep(time.Millisecond)
				}
				s.gh.setRun(100, func(r *github.Run) { r.Status = "in_progress" })
				if s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")() == nil {
					s.endRun(100)
				}
			}()
			if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if asked != 1 || s.approvals() != 1 || !strings.Contains(out.String(), "Approved environment release of run 100 (covered by your approval at the start).") {
				t.Fatalf("asked %d, approved %d\n%s", asked, s.approvals(), out.String())
			}
		})
	}
}

// A re-run's Environment is asked for; a no is final for that attempt, and
// part of the result.
func TestFollowAsksBeforeApprovingANewAttempt(t *testing.T) {
	s := newSetup(t)
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	var asked []string
	deps.Confirm = func(q string) (bool, error) {
		asked = append(asked, q)
		return len(asked) == 1, nil
	}
	go func() {
		for !strings.Contains(out.String(), "Following run 100") {
			time.Sleep(time.Millisecond)
		}
		s.gh.setRun(100, func(r *github.Run) { r.Attempt = 2; r.Status = "waiting" })
		s.gh.mu.Lock()
		s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true}}
		s.gh.mu.Unlock()
		for !strings.Contains(out.String(), "Not asking again") {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // a few more rounds
		s.endRun(100)
	}()
	err := deliver.Deliver(context.Background(), deps, followOpts)
	if err == nil || !strings.Contains(err.Error(), "run 100: stopped, nothing was delivered") {
		t.Fatalf("got %v", err)
	}
	if len(asked) != 2 || !strings.Contains(asked[1], "Approve the deployment of run 100 to environment release?") || s.approvals() != 0 {
		t.Fatalf("asked %q, approved %d", asked, s.approvals())
	}
}

// A re-run that starts after deliver listed the runs, and before it reads the
// pending approvals, is asked for as well: the approval at the start does not
// cover it.
func TestFollowAsksWhenANewAttemptStartsMeanwhile(t *testing.T) {
	s := newSetup(t)
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	var asked []string
	deps.Confirm = func(q string) (bool, error) {
		asked = append(asked, q)
		return len(asked) == 1, nil
	}
	s.gh.beforePending = func() {
		s.gh.setRun(100, func(r *github.Run) { r.Attempt = 2; r.Status = "waiting" })
		s.gh.mu.Lock()
		defer s.gh.mu.Unlock()
		s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true}}
	}
	go func() {
		for !strings.Contains(out.String(), "Not asking again") && s.approvals() == 0 {
			time.Sleep(time.Millisecond)
		}
		s.endRun(100)
	}()
	err := deliver.Deliver(context.Background(), deps, followOpts)
	if len(asked) != 2 || !strings.Contains(asked[1], "Approve the deployment of run 100 to environment release?") || s.approvals() != 0 {
		t.Fatalf("asked %q, approved %d\n%s", asked, s.approvals(), out.String())
	}
	if err == nil || !strings.Contains(err.Error(), "run 100: stopped, nothing was delivered") {
		t.Fatalf("got %v", err)
	}
}

// Another reviewer has to approve: said once, no question.
func TestFollowCannotApprove(t *testing.T) {
	s := newSetup(t)
	s.waitForApproval()
	s.gh.pending[0].CanApprove = false
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	const note = "waits for approval of environment release, which you cannot give"
	go func() {
		for !strings.Contains(out.String(), note) {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // a few more rounds
		s.endRun(100)
	}()
	err := deliver.Deliver(context.Background(), deps, followOpts)
	if err == nil || !strings.Contains(err.Error(), "the runs of v1.2.3 ended without asking for secrets") {
		t.Fatalf("got %v", err)
	}
	if strings.Count(out.String(), note) != 1 || s.approvals() != 0 {
		t.Fatalf("approved %d\n%s", s.approvals(), out.String())
	}
}

// blockingConfirm answers the first question at once; every later one waits
// until its answer is sent. It fails the test when two are open at once.
type blockingConfirm struct {
	t       *testing.T
	mu      sync.Mutex
	n, open int
	asked   chan string
	answers chan bool
}

func newBlockingConfirm(t *testing.T) *blockingConfirm {
	t.Helper()
	return &blockingConfirm{t: t, asked: make(chan string, 10), answers: make(chan bool, 10)}
}

func (b *blockingConfirm) confirm(q string) (bool, error) {
	b.mu.Lock()
	b.n++
	first := b.n == 1
	b.open++
	if b.open > 1 {
		b.t.Errorf("a second question is open: %s", q)
	}
	b.mu.Unlock()
	defer func() { b.mu.Lock(); b.open--; b.mu.Unlock() }()
	if first {
		return true, nil
	}
	b.asked <- q
	return <-b.answers, nil
}

// next returns the next question, or fails the test if none comes.
func (b *blockingConfirm) next() string {
	b.t.Helper()
	select {
	case q := <-b.asked:
		return q
	case <-time.After(10 * time.Second):
		b.t.Fatal("no question was asked")
		return ""
	}
}

// newAttempt makes run 100 a re-run once deliver follows it.
func (s *setup) newAttempt(t *testing.T, out *syncWriter) {
	t.Helper()
	for start := time.Now(); !strings.Contains(out.String(), "Following run 100"); time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("run 100 is not followed:\n%s", out.String())
		}
	}
	s.gh.mu.Lock()
	s.gh.run.Attempt = 2
	s.gh.jobs[555] = github.Job{ID: 555, RunID: 100, RunAttempt: 2, Status: "in_progress", Name: "sign"}
	s.gh.mu.Unlock()
}

// While a question is open, jobs that the approval at the start covers are
// still served, and the passphrases are still forgotten in time.
func TestFollowGoesOnWhileAQuestionIsOpen(t *testing.T) {
	s := newSetup(t)
	s.twoRuns(t)
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	c := newBlockingConfirm(t)
	deps.Confirm = c.confirm
	forgot := make(chan struct{}, 10)
	deps.Forget = func() { forgot <- struct{}{} }
	o := followOpts
	o.KeepUnlocked = 700 * time.Millisecond
	errc := make(chan error, 1)
	go func() { errc <- deliver.Deliver(context.Background(), deps, o) }()

	s.newAttempt(t, out)
	first := s.startJob(t, job{"100", "2", "555", ".github/workflows/release.yml"}, "keystore")
	if q := c.next(); q != `Deliver these secrets to job "sign" of run 100?` {
		t.Fatalf("asked %q", q)
	}
	// Unanswered so far; the other run's job gets its secrets anyway.
	if err := s.startJob(t, job{"101", "1", "556", ".github/workflows/second.yml"}, "keystore")(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `Still waiting for your answer: Deliver these secrets to job "sign" of run 100? [y/N]`) {
		t.Errorf("no reminder of the open question:\n%s", out.String())
	}
	select {
	case <-forgot:
	case <-time.After(5 * time.Second):
		t.Fatal("the passphrases were not forgotten")
	}
	c.answers <- true
	if err := first(); err != nil {
		t.Fatal(err)
	}
	s.endRun(100)
	s.endRun(101)
	if err := <-errc; err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// The question about a leftover ref and the one about another run's
// Environment come one after the other.
func TestFollowAsksOneQuestionAtATime(t *testing.T) {
	s := newSetup(t)
	s.twoRuns(t)
	s.gh.refs["placet/101-1-556"] = "stale"
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	c := newBlockingConfirm(t)
	deps.Confirm = c.confirm
	errc := make(chan error, 1)
	go func() { errc <- deliver.Deliver(context.Background(), deps, followOpts) }()

	s.newAttempt(t, out)
	s.gh.mu.Lock()
	s.gh.run.Status = "waiting"
	s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true}}
	s.gh.mu.Unlock()
	second := s.startJob(t, job{"101", "1", "556", ".github/workflows/second.yml"}, "keystore")

	var asked []string
	for range 2 {
		asked = append(asked, c.next())
		time.Sleep(50 * time.Millisecond) // time for a second question to show up
		c.answers <- true
	}
	sort.Strings(asked)
	if !strings.HasPrefix(asked[0], "Approve the deployment of run 10") || !strings.HasPrefix(asked[1], `refs/placet/101-1-556 for job "sign" exists already`) {
		t.Fatalf("asked %q", asked)
	}
	// The runner may have read the leftover payload and failed; only the
	// questions matter here.
	_ = second()
	s.gh.mu.Lock()
	j := s.gh.jobs[556]
	j.Status = "completed"
	s.gh.jobs[556] = j
	s.gh.mu.Unlock()
	s.endRun(100)
	s.endRun(101)
	<-errc
}

// A question nobody answers does not outlast --follow-timeout, and that is
// not reported as Ctrl-C.
func TestFollowTimeoutEndsAnOpenQuestion(t *testing.T) {
	s := newSetup(t)
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	c := newBlockingConfirm(t)
	deps.Confirm = c.confirm
	o := followOpts
	o.FollowTimeout = 700 * time.Millisecond
	errc := make(chan error, 1)
	go func() { errc <- deliver.Deliver(context.Background(), deps, o) }()
	s.newAttempt(t, out)
	s.startJob(t, job{"100", "2", "555", ".github/workflows/release.yml"}, "keystore")
	c.next()
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "stopped following v1.2.3") || errors.Is(err, deliver.ErrStopped) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deliver still waits for the answer")
	}
	c.answers <- false // let the reader go
	if len(s.refsEver()) != 0 {
		t.Fatal("delivered without an answer")
	}
}

// A run on a branch that is named like the tag is not what was approved.
func TestFollowDoesNotCoverABranchNamedLikeTheTag(t *testing.T) {
	s := newSetup(t)
	var err error
	s.set, err = profiles.Parse(strings.NewReader(strings.Replace(deliveryFile, "refs/tags/v*", "refs/tags/v* refs/heads/v*", 1)))
	if err != nil {
		t.Fatal(err)
	}
	base := s.iss.claims
	s.iss.claims = func(aud string) map[string]any {
		c := base(aud)
		c["ref"], c["ref_type"] = "refs/heads/v1.2.3", "branch"
		return c
	}
	deps := s.deps(t)
	var asked []string
	deps.Confirm = func(q string) (bool, error) { asked = append(asked, q); return true, nil }
	done := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")
	go func() {
		if done() == nil {
			s.endRun(100)
		}
	}()
	if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 2 || !strings.HasPrefix(asked[1], "Deliver these secrets to job") {
		t.Fatalf("asked %q", asked)
	}
}

// Listing the active runs costs several requests, so waiting for a run to
// start uses the longer scan interval.
func TestWaitingForARunUsesTheScanInterval(t *testing.T) {
	s := newSetup(t)
	s.gh.hideActiveUntil = 1 << 30
	deps := s.deps(t)
	now := time.Now()
	deps.Now = func() time.Time { return now }
	deps.Sleep = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
	o := opts
	o.Timeout, o.Interval, o.ScanInterval = 95*time.Second, 3*time.Second, 10*time.Second
	if err := deliver.Deliver(context.Background(), deps, o); err == nil {
		t.Fatal("delivered without a run")
	}
	if got := s.gh.activeRunsCalls; got != 11 {
		t.Fatalf("listed %d times in 95s, want 11", got)
	}
}

// Runs started by hand count only if the question at the start could list
// them: the inputs of a later one are someone else's choice.
func TestFollowRunsStartedByHand(t *testing.T) {
	setUp := func(t *testing.T) (*setup, deliver.Deps, *syncWriter, *[]string) {
		t.Helper()
		s := newSetup(t)
		s.twoRuns(t)
		s.gh.otherRuns[0].Event = "workflow_dispatch"
		s.gh.otherRuns[0].Actor.Login = "bob"
		deps := s.deps(t)
		out := &syncWriter{w: &bytes.Buffer{}}
		deps.Out = out
		asked := &[]string{}
		deps.Confirm = func(q string) (bool, error) { *asked = append(*asked, q); return true, nil }
		return s, deps, out, asked
	}
	t.Run("before", func(t *testing.T) {
		s, deps, out, asked := setUp(t)
		s.endRun(100)
		done := s.startJob(t, job{"101", "1", "556", ".github/workflows/second.yml"}, "keystore")
		go func() {
			if done() == nil {
				s.endRun(101)
			}
		}()
		if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		if len(*asked) != 1 || !strings.Contains(out.String(), "run 101 by bob: .github/workflows/second.yml") {
			t.Fatalf("asked %q\n%s", *asked, out.String())
		}
	})
	t.Run("after", func(t *testing.T) {
		s, deps, out, asked := setUp(t)
		later := s.gh.otherRuns
		s.gh.otherRuns = nil
		deps.Confirm = func(q string) (bool, error) {
			*asked = append(*asked, q)
			s.gh.mu.Lock()
			s.gh.otherRuns = later // while the question is open
			s.gh.mu.Unlock()
			return true, nil
		}
		s.startJob(t, job{"101", "1", "556", ".github/workflows/second.yml"}, "keystore")
		first := s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")
		go func() {
			if first() == nil {
				s.endRun(100)
			}
		}()
		if err := deliver.Deliver(context.Background(), deps, followOpts); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		if refs := s.refsEver(); len(refs) != 1 || refs[0] != "placet/100-1-555" {
			t.Fatalf("refs %v", refs)
		}
		if n := strings.Count(out.String(), "Skipping run 101: bob started it by hand"); n != 1 || len(*asked) != 1 {
			t.Fatalf("said %d times, asked %q\n%s", n, *asked, out.String())
		}
	})
}

// A re-run that starts while the question at the start is open is not the
// attempt that question was about.
func TestFollowReRunDuringTheQuestion(t *testing.T) {
	s := newSetup(t)
	deps := s.deps(t)
	var asked []string
	deps.Confirm = func(q string) (bool, error) {
		asked = append(asked, q)
		if len(asked) == 1 {
			s.gh.setRun(100, func(r *github.Run) { r.Attempt = 2; r.Status = "waiting" })
			s.gh.mu.Lock()
			s.gh.pending = []github.PendingDeployment{{EnvironmentID: 7, EnvironmentName: "release", CanApprove: true}}
			s.gh.mu.Unlock()
			return true, nil
		}
		s.endRun(100)
		return false, nil
	}
	if err := deliver.Deliver(context.Background(), deps, followOpts); err == nil {
		t.Fatal("no error after a no")
	}
	if len(asked) != 2 || !strings.Contains(asked[1], "Approve the deployment of run 100") || s.approvals() != 0 {
		t.Fatalf("asked %q, approved %d", asked, s.approvals())
	}
}
