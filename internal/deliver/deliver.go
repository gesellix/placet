// Package deliver implements the maintainer side of a delivery (spec-v1.md
// sections 5.3, 6.3 and 7).
package deliver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/oidc"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/vault"
)

// GitHub is the part of the GitHub API deliver needs, bound to one
// repository.
type GitHub interface {
	RepoID() (string, error)
	Run(id int64) (*github.Run, error)
	Job(id int64) (*github.Job, error)
	ActiveRuns() ([]github.Run, error)
	CommitRuns(sha string) ([]github.Run, error)
	TagCommit(tag string) (string, error)
	Artifacts(runID int64, name string) ([]github.Artifact, error)
	ArtifactFile(artifactID int64, file string) ([]byte, error)
	PendingDeployments(runID int64) ([]github.PendingDeployment, error)
	ApproveDeployment(runID, environmentID int64, comment string) error
	CreateBlob(data []byte) (string, error)
	CreateRef(ref, sha string) error
	DeleteRef(ref string) error
	RefSHA(ref string) (string, error) // empty: no such ref
}

// Deps are deliver's collaborators, replaceable in tests.
type Deps struct {
	GitHub   GitHub
	Profiles *profiles.Set
	Vault    *vault.Vault
	// Local are the maintainer's local vaults (nil: none); Commands runs
	// their commands and holds the passphrases. Deliver wipes Commands when
	// it returns.
	Local    *localvault.Set
	Commands *localvault.Runner
	// Maintainers verifies who signed a vault entry.
	Maintainers vault.Verifier
	// Identity decrypts the maintainer's identity; called for each secret
	// from the repository vault (it asks for the passphrase the first time,
	// and keeps what it needs until Forget).
	Identity func() (age.Identity, error)
	// Signer returns the maintainer's login and signing key, which sign the
	// payload for runners that check it (request format 2). It may share
	// the unlocked identity with Identity.
	Signer  func() (vault.Signer, error)
	KeySet  func(context.Context) (oidc.KeySet, error)
	Confirm func(question string) (bool, error)
	Out     io.Writer
	Now     func() time.Time
	Sleep   func(context.Context, time.Duration) error
	// KeepAwake asks the computer not to sleep until stop is called; nil:
	// not asked.
	KeepAwake func(reason string) (stop func(), err error)
	// Forget drops what Identity and Signer keep, so that the next use asks
	// for the passphrase again; nil: nothing kept. Limited says why kept
	// passphrases are in plain memory, nil when they are in locked memory.
	Forget  func()
	Limited func() error
}

// Options control one delivery.
type Options struct {
	RunID int64 // 0: find the waiting run
	// Tag follows every run of a profiled workflow for the tag's commit,
	// instead of one run (see follow).
	Tag string
	Yes bool // do not ask before approving and delivering
	// Timeout bounds each wait: for a run to start, for its request, and
	// for each job's confirmation.
	Timeout  time.Duration
	Interval time.Duration
	// FollowTimeout bounds following a tag as a whole; ScanInterval is how
	// often its runs are listed (0: Interval).
	FollowTimeout time.Duration
	ScanInterval  time.Duration
	// KeepUnlocked is how long following a tag keeps the passphrases after
	// they were entered; 0: until deliver ends.
	KeepUnlocked time.Duration
}

type deliverer struct {
	Deps
	opts    Options
	skipped map[int64]bool // request artifacts that did not parse
	keys    oidc.KeySet    // the issuer's keys, once fetched
	noted   map[string]bool
	// takenUp holds the check runs this deliver serves or has served, whose
	// acknowledgement is therefore no surprise.
	takenUp map[string]bool

	// When following a tag, jobs are served concurrently: outMu keeps
	// lines from interleaving, keysMu guards keys. askMu is the terminal:
	// whoever asks a question or may ask for a passphrase holds it, so only
	// one prompt is open. secretsMu is held while the identity or the
	// commands of local vaults are used, never while a question is open.
	// Taken in this order: askMu, secretsMu.
	outMu, keysMu, askMu, secretsMu sync.Mutex
	// question is the open question, empty if none; guarded by outMu.
	question string
	// covered reports whether the approval given at the start of a follow
	// covers a verified request; nil: every job is asked for.
	covered func(v *verified) bool
	// approvedEnv reports whether that approval covers approving the
	// environment of a run; nil: asked for.
	approvedEnv func(run *github.Run, env string) bool
	// unlockedAt is when the passphrases were entered while following a
	// tag, zero when they are not kept; guarded by secretsMu.
	unlockedAt time.Time
	// agreed holds the jobs, with their secrets, and the environments you
	// said yes to; guarded by askMu.
	agreed map[string]bool
	// unready names a request that was listed but not downloadable in the
	// last round, "" for none.
	unready string
	// ackedSeen: a request had an acknowledgement before deliver served it.
	ackedSeen bool
}

// confirmJob asks whether to deliver to the job. Called under askMu.
func (d *deliverer) confirmJob(ctx context.Context, v *verified, requested []string) error {
	// A delivery that is tried again after a temporary error does not ask
	// twice for the same secrets.
	key := v.claims.CheckRunID + " " + strings.Join(requested, " ")
	if d.agreed[key] {
		return nil
	}
	if err := d.confirm(ctx, fmt.Sprintf("Deliver these secrets to job %q of run %d?", v.job.Name, v.run.ID)); err != nil {
		if errors.Is(err, errDeclined) {
			return fmt.Errorf("you declined job %q of run %d, nothing was delivered. It still waits, until its timeout: placet deliver --run %d serves it after all, or cancel the run", v.job.Name, v.run.ID, v.run.ID)
		}
		return err
	}
	d.agreed[key] = true
	return nil
}

// forget wipes the kept passphrases and identity; the next use asks again.
func (d *deliverer) forget() {
	if d.Commands != nil {
		d.Commands.Close()
	}
	if d.Forget != nil {
		d.Forget()
	}
}

func (d *deliverer) logf(format string, args ...any) {
	d.outMu.Lock()
	defer d.outMu.Unlock()
	fmt.Fprintln(d.Out, printable(fmt.Sprintf(format, args...)))
}

// printable escapes control characters, so that text from GitHub or from an
// artifact cannot move the cursor or rewrite what the terminal shows.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			fmt.Fprintf(&b, "\\x%02x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (d *deliverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// clock is the time for messages, in UTC like the timestamps of the
// runner's log.
func (d *deliverer) clock() string { return d.now().UTC().Format("2006-01-02 15:04:05 UTC") }

func (d *deliverer) sleep(ctx context.Context, dur time.Duration) error {
	if d.Sleep != nil {
		return d.Sleep(ctx, dur)
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// errDeclined is the answer "no" to one of deliver's questions.
var errDeclined = errors.New("stopped, nothing was delivered")

// confirm asks a question; called under askMu. It returns when ctx ends, so
// that a question nobody answers does not outlast deliver's own deadline;
// the read from the terminal then ends with the process.
func (d *deliverer) confirm(ctx context.Context, question string) error {
	if d.opts.Yes {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	d.setQuestion(question)
	defer d.setQuestion("")
	type answer struct {
		ok  bool
		err error
	}
	answered := make(chan answer, 1)
	go func() {
		ok, err := d.Confirm(question)
		answered <- answer{ok, err}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case a := <-answered:
		if a.err != nil {
			return a.err
		}
		if !a.ok {
			return errDeclined
		}
		return nil
	}
}

func (d *deliverer) setQuestion(q string) {
	d.outMu.Lock()
	defer d.outMu.Unlock()
	d.question = q
}

func (d *deliverer) openQuestion() string {
	d.outMu.Lock()
	defer d.outMu.Unlock()
	return d.question
}

// Deliver runs one delivery.
func Deliver(ctx context.Context, deps Deps, opts Options) error {
	d := &deliverer{Deps: deps, opts: opts, skipped: map[int64]bool{}, noted: map[string]bool{}, takenUp: map[string]bool{}, agreed: map[string]bool{}}
	if d.Commands != nil {
		defer d.Commands.Close()
	}
	if d.KeepAwake != nil {
		if stop, err := d.KeepAwake("placet deliver waits for workflow runs to ask for secrets"); err != nil {
			d.logf("Cannot keep the computer awake (%v): if it sleeps, the delivery stops.", err)
		} else {
			defer stop()
		}
	}
	if opts.Tag != "" {
		return d.follow(ctx)
	}
	run, err := d.pickRun(ctx)
	if err != nil {
		return stopped(err, "nothing was delivered")
	}
	d.logf("Run %d (attempt %d): %s, %s on %s by %s\n  %s", run.ID, run.Attempt, run.Workflow(), run.Event, run.HeadBranch, run.Actor.Login, run.HTMLURL)

	requests, err := d.waitForRequests(ctx, run)
	if err != nil {
		return stopped(err, "nothing was delivered")
	}
	// Each job (matrix leg) on its own: one that fails or is declined does
	// not keep the others from their secrets.
	var errs []error
	for _, req := range requests {
		if err := d.deliverOne(ctx, run, req); err != nil {
			err = fmt.Errorf("check run %s: %w", req.checkRunID, stopped(err, "the payload ref was removed"))
			if len(requests) > 1 {
				d.logf("%v", err)
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
	}
	return errors.Join(errs...)
}

// ErrStopped is returned when the user stopped deliver with Ctrl-C.
var ErrStopped = errors.New("stopped (Ctrl-C)")

// stopped turns a cancellation by Ctrl-C into a message that says what
// state was left behind.
func stopped(err error, state string) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w, %s", ErrStopped, state)
	}
	return err
}

// pickRun takes the run given with --run, or waits up to the timeout for
// the one active run of a profiled workflow: a run that started a moment
// ago may not be listed yet.
func (d *deliverer) pickRun(ctx context.Context) (*github.Run, error) {
	if d.opts.RunID != 0 {
		run, err := d.GitHub.Run(d.opts.RunID)
		if err != nil {
			return nil, fmt.Errorf("read run %d: %w", d.opts.RunID, err)
		}
		if !run.Active() {
			return nil, fmt.Errorf("run %d is %s, not waiting or in progress", run.ID, run.Status)
		}
		return run, nil
	}
	deadline := d.now().Add(d.opts.Timeout)
	announced := false
	poll := d.poller(deadline)
	for {
		runs, err := d.GitHub.ActiveRuns()
		if err != nil {
			err = fmt.Errorf("list active runs: %w", err)
		}
		wait, err := poll.next(err)
		if err != nil {
			return nil, err
		}
		switch candidates := d.candidates(runs); len(candidates) {
		case 0:
		case 1:
			return &candidates[0], nil
		default:
			var lines []string
			for _, r := range candidates {
				lines = append(lines, fmt.Sprintf("  %d  %s  %s  %s", r.ID, r.Workflow(), r.HeadBranch, r.Status))
			}
			return nil, fmt.Errorf("several runs are active, pass --run with one of:\n%s", strings.Join(lines, "\n"))
		}
		if !announced {
			d.logf("Waiting up to %s for a run of a workflow in .placet/delivery to start (Ctrl-C to stop)...", words(d.opts.Timeout))
			announced = true
		}
		if poll.expired() {
			return nil, poll.timeout(fmt.Errorf("no run of a workflow in .placet/delivery started within %s (pass --run, or --tag to follow a release)", words(d.opts.Timeout)))
		}
		if err := d.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// candidates are the runs of profiled workflows that a profile could
// serve, each once. Runs of such a workflow on another ref are named once,
// since they may be what the user expects to be served.
func (d *deliverer) candidates(runs []github.Run) []github.Run {
	workflows := map[string]bool{}
	for _, w := range d.Profiles.Workflows() {
		workflows[w] = true
	}
	seen := map[int64]bool{}
	var candidates []github.Run
	for _, r := range runs {
		if workflows[r.Workflow()] && !seen[r.ID] {
			seen[r.ID] = true
			if err := d.runFits(&r); err != nil {
				if key := fmt.Sprintf("unfit/%d", r.ID); !d.noted[key] {
					d.logf("Skipping run %d: %v.", r.ID, err)
					d.noted[key] = true
				}
				continue
			}
			candidates = append(candidates, r)
		}
	}
	return candidates
}

// approve approves a pending deployment when the Environment has required
// reviewers. Without them there is nothing pending, and the delivery itself
// is the approval.
func (d *deliverer) approve(ctx context.Context, run *github.Run) error {
	pending, err := d.GitHub.PendingDeployments(run.ID)
	if err != nil {
		return fmt.Errorf("list pending deployments: %w", err)
	}
	for _, p := range pending {
		if err := d.approveEnvironment(ctx, run, p); err != nil {
			return err
		}
	}
	return nil
}

// approvalKey names one Environment of one attempt of a run.
func approvalKey(run *github.Run, env string) string {
	return fmt.Sprintf("%d/%d/%s", run.ID, run.Attempt, env)
}

// approveEnvironment approves one pending deployment, if you can.
func (d *deliverer) approveEnvironment(ctx context.Context, run *github.Run, p github.PendingDeployment) error {
	if !p.CanApprove {
		// Asked again every round: say it once per attempt.
		key := approvalKey(run, p.EnvironmentName)
		if !d.noted[key] {
			d.logf("The run waits for approval of environment %s, which you cannot give; waiting for another reviewer.", p.EnvironmentName)
			d.noted[key] = true
		}
		return nil
	}
	// The job's request, and with it the OIDC check, only comes after the
	// approval. Approving also releases the Environment's own secrets, so
	// check first what can be known about the run.
	if err := d.runFits(run); err != nil {
		return fmt.Errorf("not approving environment %s: %w (approve it in GitHub if you mean to)", p.EnvironmentName, err)
	}
	if !d.profiled(run, p.EnvironmentName) {
		// Another job's Environment: not placet's to approve, and no reason
		// to keep the profiled jobs from their secrets.
		key := approvalKey(run, p.EnvironmentName)
		if !d.noted[key] {
			d.logf("Not approving environment %s: no profile in .placet/delivery allows %s on %s with this environment (approve it in GitHub if you mean to).", p.EnvironmentName, run.Workflow(), run.HeadBranch)
			d.noted[key] = true
		}
		return nil
	}
	comment, note := "approved with placet deliver", ""
	if d.approvedEnv != nil && d.approvedEnv(run, p.EnvironmentName) {
		comment, note = "approved with placet deliver --tag", " (covered by your approval at the start)"
	} else if err := d.confirmEnvironment(ctx, run, p.EnvironmentName); err != nil {
		return err
	}
	if err := d.GitHub.ApproveDeployment(run.ID, p.EnvironmentID, comment); err != nil {
		return fmt.Errorf("approve environment %s: %w", p.EnvironmentName, err)
	}
	d.logf("Approved environment %s of run %d%s.", p.EnvironmentName, run.ID, note)
	return nil
}

// confirmEnvironment asks before approving an environment, once: an
// approval that is tried again after a temporary error is not asked twice.
func (d *deliverer) confirmEnvironment(ctx context.Context, run *github.Run, env string) error {
	d.askMu.Lock()
	defer d.askMu.Unlock()
	key := approvalKey(run, env)
	if d.agreed[key] {
		return nil
	}
	if err := d.confirm(ctx, fmt.Sprintf("Approve the deployment of run %d to environment %s?", run.ID, env)); err != nil {
		return err
	}
	d.agreed[key] = true
	return nil
}

// isPullRequest reports whether an event is one of a pull request. Such runs
// never get secrets: they may build code nobody reviewed, also with
// pull_request_target, whose ref is the (protected) base branch.
func isPullRequest(event string) bool { return strings.HasPrefix(event, "pull_request") }

// runFits checks that a profile could serve the run: same workflow, and a
// ref pattern that fits the run's branch or tag. GitHub's run lists the ref
// name without its kind, so either fits here; the OIDC check of the request
// sees the full ref.
func (d *deliverer) runFits(run *github.Run) error {
	if isPullRequest(run.Event) {
		return fmt.Errorf("run %d was started by %s, which no profile allows", run.ID, run.Event)
	}
	for _, p := range d.Profiles.Profiles() {
		if matchesRun(p, run) {
			return nil
		}
	}
	return fmt.Errorf("no profile in .placet/delivery allows %s on %s", run.Workflow(), run.HeadBranch)
}

// profiled reports whether a profile that fits the run names env.
func (d *deliverer) profiled(run *github.Run, env string) bool {
	for _, p := range d.Profiles.Profiles() {
		if p.Environment == env && matchesRun(p, run) {
			return true
		}
	}
	return false
}

func matchesRun(p *profiles.Profile, run *github.Run) bool {
	return p.Workflow == run.Workflow() &&
		(p.MatchesRef("refs/heads/"+run.HeadBranch) || p.MatchesRef("refs/tags/"+run.HeadBranch))
}

// pending is a request artifact that has no acknowledgement yet.
type pending struct {
	checkRunID string
	req        *delivery.Request
}

// waitForRequests waits until the run has published at least one request
// that has not been acknowledged yet. Meanwhile it approves the run's
// environments: a job behind earlier ones asks for that only later.
func (d *deliverer) waitForRequests(ctx context.Context, run *github.Run) ([]pending, error) {
	deadline := d.now().Add(d.opts.Timeout)
	announced := false
	poll := d.poller(deadline)
	for round := 0; ; round++ {
		if round%statusEvery == 0 {
			if err := d.approve(ctx, run); err != nil {
				if _, err := poll.next(err); err != nil {
					return nil, err
				}
			}
		}
		reqs, err := d.openRequests(run)
		wait, err := poll.next(err)
		if err != nil {
			return nil, err
		}
		if len(reqs) > 0 {
			return reqs, nil
		}
		if !announced {
			d.logf("Waiting up to %s for the run to ask for secrets (Ctrl-C to stop)...", words(d.opts.Timeout))
			announced = true
		}
		if err := d.checkStillRunning(poll, func() error {
			r, err := d.GitHub.Run(run.ID)
			if err == nil && !r.Active() {
				err = fmt.Errorf("run %d ended (%s) without asking for secrets", run.ID, r.Status)
				return errFinal{err}
			}
			return err
		}); err != nil {
			return nil, err
		}
		if poll.expired() {
			err := fmt.Errorf("the run asked for no secrets within %s", words(d.opts.Timeout))
			if name := d.unready; name != "" {
				err = fmt.Errorf("artifact %s was listed, but could not be downloaded within %s", name, words(d.opts.Timeout))
			}
			return nil, poll.timeout(err)
		}
		if err := d.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// poller keeps a polling loop going through transient API errors, with a
// growing delay, and remembers the last one for the timeout message.
type poller struct {
	d        *deliverer
	deadline time.Time
	backoff  github.Backoff
	lastErr  error
	rounds   int
}

// pollMax is the longest delay placet chooses itself; a longer one was
// asked for by GitHub (rate limit).
const pollMax = time.Minute

// statusEvery is how many polling rounds pass between checks that the run
// or job is still going.
const statusEvery = 5

// errFinal marks a status check result that ends the wait.
type errFinal struct{ error }

func (e errFinal) Unwrap() error { return e.error }

// checkStillRunning runs check every statusEvery rounds. It returns the
// error of a check that found the run or job ended; API errors are left to
// the next round.
func (d *deliverer) checkStillRunning(p *poller, check func() error) error {
	p.rounds++
	if p.rounds%statusEvery != 0 {
		return nil
	}
	var final errFinal
	if err := check(); errors.As(err, &final) {
		return final.error
	}
	return nil
}

func (d *deliverer) poller(deadline time.Time) *poller {
	return &poller{d: d, deadline: deadline, backoff: github.Backoff{Base: d.opts.Interval, Max: pollMax}}
}

// expired reports whether the deadline has passed. The last attempt is the
// one at the deadline, since next and limit never wait beyond it.
func (p *poller) expired() bool { return !p.d.now().Before(p.deadline) }

// limit shortens a wait to the time left until the deadline.
func (p *poller) limit(wait time.Duration) time.Duration {
	return max(0, min(wait, p.deadline.Sub(p.d.now())))
}

// next returns how long to wait before the next attempt, at most until the
// deadline; a non-transient error is returned as is.
func (p *poller) next(err error) (time.Duration, error) {
	if err == nil {
		p.backoff.Reset()
		p.lastErr = nil
		return p.limit(p.d.opts.Interval), nil
	}
	wait, transient := p.backoff.Next(err)
	if !transient {
		return 0, err
	}
	switch {
	case wait > pollMax:
		wait = p.limit(wait)
		p.d.logf("GitHub API error, retrying in %s: %v", words(wait), err)
	case p.lastErr == nil:
		p.d.logf("GitHub API error, retrying: %v", err)
	}
	p.lastErr = err
	return p.limit(wait), nil
}

func (p *poller) timeout(err error) error {
	if p.lastErr != nil {
		return fmt.Errorf("%w (last error: %w)", err, p.lastErr)
	}
	return err
}

func (d *deliverer) openRequests(run *github.Run) ([]pending, error) {
	artifacts, err := d.GitHub.Artifacts(run.ID, "")
	if err != nil {
		return nil, fmt.Errorf("list the run's artifacts: %w", err)
	}
	acked := map[string]bool{}
	for _, a := range artifacts {
		if id, ok := delivery.AckCheckRunID(a.Name); ok {
			acked[id] = true
		}
	}
	var out []pending
	d.unready = ""
	for _, a := range artifacts {
		id, ok := delivery.RequestCheckRunID(a.Name)
		if !ok || a.Expired {
			continue
		}
		if acked[id] {
			// Usually an earlier delivery. Any job of the run can upload an
			// artifact by that name, though, so say that it is skipped.
			if key := "acked/" + id; !d.takenUp[id] && !d.noted[key] {
				d.logf("Skipping the request of check run %s: it has an acknowledgement already, from an earlier delivery.\n"+
					"  If that job still waits, another job uploaded the acknowledgement: check the run, then re-run the job.", id)
				d.noted[key] = true
				d.ackedSeen = true
			}
			continue
		}
		if d.skipped[a.ID] {
			continue
		}
		data, err := d.GitHub.ArtifactFile(a.ID, delivery.RequestFile)
		if github.NotFound(err) {
			// Listed, but not downloadable yet: the next poll gets it.
			d.unready = a.Name
			if key := "unready/" + a.Name; !d.noted[key] {
				d.logf("Artifact %s is listed, but not downloadable yet; looking again.", a.Name)
				d.noted[key] = true
			}
			continue
		}
		if err != nil && !errors.Is(err, github.ErrBadArtifact) {
			return nil, fmt.Errorf("download artifact %s: %w", a.Name, err)
		}
		var req *delivery.Request
		if err == nil {
			req, err = delivery.ParseRequest(data)
		}
		if err != nil {
			// Any job of the run can upload an artifact by this name; one
			// that does not parse must not keep the others from delivery.
			d.logf("Ignoring artifact %s: %v", a.Name, err)
			d.skipped[a.ID] = true
			continue
		}
		out = append(out, pending{checkRunID: id, req: req})
	}
	return out, nil
}

// notPublished marks a failure before the payload was published: nothing
// happened yet, so the delivery can be tried again.
type notPublished struct{ error }

func (e notPublished) Unwrap() error { return e.error }

// canRetry reports whether a failed delivery may work a moment later: a
// temporary error, before anything was published.
func canRetry(err error) bool {
	var early notPublished
	if !errors.As(err, &early) {
		return false
	}
	_, transient := github.Transient(err)
	return transient
}

func (d *deliverer) deliverOne(ctx context.Context, run *github.Run, p pending) error {
	req := p.req
	v, err := d.checkRequest(ctx, run, p)
	if err != nil {
		return notPublished{err}
	}
	payload, err := d.prepare(ctx, v, req)
	if err != nil {
		return notPublished{err}
	}
	return d.publish(ctx, run, v.job, payload)
}

// sealedPayload is a payload ready to be published.
type sealedPayload struct {
	binding delivery.Binding
	nonce   string // empty for payload format 1
	data    []byte
}

// prepare shows what a verified request gets, asks (unless the approval at
// the start covers it), reads the secrets and seals the payload.
func (d *deliverer) prepare(ctx context.Context, v *verified, req *delivery.Request) (*sealedPayload, error) {
	sources, summary, err := d.review(v, req)
	if err != nil {
		return nil, err
	}
	covered := d.covered != nil && d.covered(v)
	if covered {
		summary += "\n  approved  by your approval at the start"
		// Needs no prompt while the passphrases are kept, so it does not
		// wait for a question about another job.
		d.secretsMu.Lock()
		if !d.unlockedAt.IsZero() {
			defer d.secretsMu.Unlock()
			if q := d.openQuestion(); q != "" {
				summary += "\n\nStill waiting for your answer: " + q + " [y/N]"
			}
			d.logf("%s", summary)
			return d.seal(ctx, v, req, sources)
		}
		d.secretsMu.Unlock()
	}

	d.askMu.Lock()
	defer d.askMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.logf("%s", summary)
	if !covered {
		if err := d.confirmJob(ctx, v, req.Secrets); err != nil {
			return nil, err
		}
	}
	d.secretsMu.Lock()
	defer d.secretsMu.Unlock()
	if d.covered != nil && d.unlockedAt.IsZero() {
		// Forgotten after --keep-unlocked: this job asks for them again.
		d.unlockedAt = d.now()
	}
	return d.seal(ctx, v, req, sources)
}

// review checks a verified request against its profile and the vaults, and
// describes what it would get.
func (d *deliverer) review(v *verified, req *delivery.Request) (sources map[string]*localvault.Entry, summary string, err error) {
	claims, job, profile := v.claims, v.job, v.profile
	var denied []string
	for _, s := range req.Secrets {
		if !profile.Allows(s) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return nil, "", fmt.Errorf("profile [%s] does not allow %s", profile.Name, strings.Join(denied, ", "))
	}

	sources, err = d.plan(req.Secrets)
	if err != nil {
		return nil, "", err
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, "\n"+format, args...) }

	protected := "not protected"
	if claims.RefProtected == "true" {
		protected = "protected"
	}
	line("Verified: the key belongs to job %q (check run %s) of run %s attempt %s (profile [%s]).", job.Name, claims.CheckRunID, claims.RunID, claims.RunAttempt, profile.Name)
	line("  workflow  %s at %s", claims.WorkflowRef, claims.WorkflowSHA)
	if claims.JobWorkflowRef != "" && claims.JobWorkflowRef != claims.WorkflowRef {
		line("  job from  %s", claims.JobWorkflowRef)
	}
	line("  ref       %s (%s, %s), event %s, by %s", claims.Ref, claims.RefType, protected, claims.EventName, claims.Actor)
	line("  env       %s", claims.Environment)
	line("  secrets   %s", strings.Join(req.Secrets, ", "))
	for _, name := range req.Secrets {
		if e := sources[name]; e != nil {
			line("  local     %s from local vault %s (its command runs after you confirm)", name, e.Vault.Name)
		}
	}
	if delivery.PayloadFormatFor(req.Format) < 2 {
		line("  warning   this job runs an older receive action (request format %d), which does not check\n"+
			"            who delivered; update gesellix/placet/receive in the workflow", req.Format)
	}
	return sources, b.String(), nil
}

// seal reads the requested secrets and seals them for the job. Called under
// secretsMu.
func (d *deliverer) seal(ctx context.Context, v *verified, req *delivery.Request, sources map[string]*localvault.Entry) (*sealedPayload, error) {
	claims, format := v.claims, delivery.PayloadFormatFor(req.Format)
	payload := delivery.Payload{
		Binding: delivery.Binding{RunID: claims.RunID, RunAttempt: claims.RunAttempt, CheckRunID: claims.CheckRunID},
		Secrets: map[string][]byte{},
	}
	var signer *vault.Signer
	if format >= 2 {
		if d.Signer == nil {
			return nil, errors.New("signing the payload needs the maintainer's signing key")
		}
		s, err := d.Signer()
		if err != nil {
			return nil, err
		}
		signer = &s
		payload.Repository = claims.Repository
		if payload.Nonce, err = delivery.NewNonce(); err != nil {
			return nil, err
		}
	}
	// Wipe every value once it is sealed, or when something fails.
	defer func() {
		for _, v := range payload.Secrets {
			clear(v)
		}
	}()
	for _, name := range req.Secrets {
		value, err := d.secret(ctx, name, sources[name])
		if err != nil {
			return nil, err
		}
		payload.Secrets[name] = value
	}
	sealed, err := delivery.Seal(payload, req.Recipient, format, signer)
	if err != nil {
		return nil, err
	}
	return &sealedPayload{binding: payload.Binding, nonce: payload.Nonce, data: sealed}, nil
}

// checkRequest verifies the token, finds the job it belongs to through the
// API, picks the profile for that job's real name, and checks the token
// against the profile.
// verified is a request that passed checkRequest.
type verified struct {
	claims  *oidc.Claims
	job     *github.Job
	profile *profiles.Profile
	run     *github.Run // the run as read for the check
}

// verifyToken checks the token's signature with the issuer's keys. The
// keys are fetched once per deliver, and again once when a token does not
// verify with them, in case GitHub rotated its keys meanwhile.
func (d *deliverer) verifyToken(ctx context.Context, token string) (*oidc.Claims, error) {
	d.keysMu.Lock()
	defer d.keysMu.Unlock()
	if d.keys != nil {
		if claims, err := oidc.Verify(token, d.keys); err == nil {
			return claims, nil
		}
	}
	keys, err := d.KeySet(ctx)
	if err != nil {
		return nil, err
	}
	d.keys = keys
	return oidc.Verify(token, keys)
}

func (d *deliverer) checkRequest(ctx context.Context, run *github.Run, p pending) (*verified, error) {
	claims, err := d.verifyToken(ctx, p.req.IDToken)
	if err != nil {
		return nil, err
	}
	if claims.CheckRunID != p.checkRunID {
		return nil, fmt.Errorf("the token is for check run %q, the artifact for %q", claims.CheckRunID, p.checkRunID)
	}
	jobID, err := strconv.ParseInt(p.checkRunID, 10, 64)
	if err != nil {
		return nil, err
	}
	job, err := d.GitHub.Job(jobID)
	if err != nil {
		return nil, fmt.Errorf("look up the job: %w", err)
	}
	// Fresh state: whether the run is still active decides about an expired
	// token, and its current attempt must be the token's.
	current, err := d.GitHub.Run(run.ID)
	if err != nil {
		return nil, fmt.Errorf("read run %d: %w", run.ID, err)
	}
	if job.RunID != current.ID || job.RunAttempt != current.Attempt {
		return nil, fmt.Errorf("job %d belongs to run %d attempt %d, not run %d attempt %d", job.ID, job.RunID, job.RunAttempt, current.ID, current.Attempt)
	}
	if job.Status != "in_progress" {
		return nil, fmt.Errorf("job %q is %s, not in progress", job.Name, job.Status)
	}

	if isPullRequest(claims.EventName) {
		return nil, fmt.Errorf("the run was started by %s: pull request runs get no secrets", claims.EventName)
	}

	matches := d.Profiles.Match(current.Workflow(), job.Name)
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("no profile in .placet/delivery for job %q of %s", job.Name, current.Workflow())
	case 1:
	default:
		var names []string
		for _, m := range matches {
			names = append(names, "["+m.Name+"]")
		}
		return nil, fmt.Errorf("job %q of %s fits several profiles: %s", job.Name, current.Workflow(), strings.Join(names, ", "))
	}
	profile := matches[0]

	repoID, err := d.GitHub.RepoID()
	if err != nil {
		return nil, fmt.Errorf("read the repository: %w", err)
	}
	want := oidc.Expect{
		Recipient:           p.req.Recipient,
		RepositoryID:        repoID,
		RunID:               strconv.FormatInt(current.ID, 10),
		RunAttempt:          strconv.Itoa(current.Attempt),
		Environment:         profile.Environment,
		Workflow:            profile.Workflow,
		RefPatterns:         profile.Refs,
		CheckRunID:          p.checkRunID,
		RequireProtectedRef: profile.RequireProtectedRef,
	}
	if err := oidc.Check(claims, want, d.now(), current.Active()); err != nil {
		return nil, err
	}
	return &verified{claims: claims, job: job, profile: profile, run: current}, nil
}

// plan decides where each requested secret comes from, before anything is
// asked or run: the repository vault or exactly one local vault. A name
// that exists in several vaults, or in none, is refused. The result holds
// the local entry of every secret that comes from a local vault.
func (d *deliverer) plan(names []string) (map[string]*localvault.Entry, error) {
	sources := map[string]*localvault.Entry{}
	for _, name := range names {
		var where []string
		inRepo, err := d.Vault.Has(name)
		if err != nil {
			return nil, err
		}
		if inRepo {
			where = append(where, "the repository vault")
		}
		locals := d.Local.Find(name)
		for _, e := range locals {
			where = append(where, "local vault "+e.Vault.Name)
		}
		switch {
		case len(where) == 0:
			return nil, noVaultError{name}
		case len(where) > 1:
			return nil, fmt.Errorf("secret %q is in more than one vault: %s (remove it from all but one, nothing was delivered)", name, strings.Join(where, ", "))
		}
		if len(locals) == 1 {
			e := locals[0]
			sources[name] = &e
		}
	}
	return sources, nil
}

// noVaultError: a secret that neither the repository vault nor a local
// vault has.
type noVaultError struct{ name string }

func (e noVaultError) Error() string {
	return fmt.Sprintf("secret %q is in no vault (neither the repository vault nor a local vault)", e.name)
}

// secret returns the value, from the local vault entry if there is one. The
// identity is unlocked only when a secret comes from the repository vault.
func (d *deliverer) secret(ctx context.Context, name string, local *localvault.Entry) ([]byte, error) {
	if local != nil {
		if d.Commands == nil {
			return nil, errors.New("local vaults need a command runner")
		}
		return d.Commands.Get(ctx, local.Vault, local.Secret)
	}
	id, err := d.Identity()
	if err != nil {
		return nil, err
	}
	e, err := d.Vault.Get(name, id, d.Maintainers)
	if err != nil {
		return nil, err
	}
	return e.Value, nil
}

// publish writes the payload ref, waits for the acknowledgement, and deletes
// the ref in every case.
func (d *deliverer) publish(ctx context.Context, run *github.Run, job *github.Job, p *sealedPayload) (err error) {
	b := p.binding
	sha, err := d.GitHub.CreateBlob(p.data)
	if err != nil {
		return notPublished{fmt.Errorf("upload the payload: %w", err)}
	}
	ref := delivery.PayloadRef(b)
	if err := d.createRef(ctx, job, ref, sha); err != nil {
		return notPublished{err}
	}
	defer func() {
		if delErr := d.removeRef(ref, sha); delErr != nil {
			d.logf("Could not delete refs/%s: %v (delete it by hand)", ref, delErr)
			if err == nil {
				err = delErr
			}
		}
	}()
	d.logf("Published the encrypted payload at %s, waiting up to %s for job %q to confirm (Ctrl-C to stop)...", d.clock(), words(d.opts.Timeout), job.Name)

	deadline := d.now().Add(d.opts.Timeout)
	rejected := map[int64]bool{}
	poll := d.poller(deadline)
	for {
		ack, err := d.findAck(run, b, p.nonce, rejected)
		wait, err := poll.next(err)
		if err != nil {
			return err
		}
		if ack {
			d.logf("Delivered: job %q (check run %s) confirmed receipt at %s.", job.Name, b.CheckRunID, d.clock())
			return nil
		}
		if err := d.checkStillRunning(poll, func() error {
			j, err := d.GitHub.Job(job.ID)
			if err == nil && j.Status != "in_progress" {
				return errFinal{fmt.Errorf("job %q is %s and did not confirm receipt; see its receive step's log", job.Name, j.Status)}
			}
			return err
		}); err != nil {
			return err
		}
		if poll.expired() {
			return poll.timeout(fmt.Errorf("the run did not confirm within %s (if the receive step got the secrets but could not upload its acknowledgement, its log says so)", words(d.opts.Timeout)))
		}
		if err := d.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

// removeRef deletes the payload ref, unless it holds another payload by
// now: another maintainer replaced it to deliver to the same job.
func (d *deliverer) removeRef(ref, sha string) error {
	if now, err := d.GitHub.RefSHA(ref); err == nil && now != "" && now != sha {
		d.logf("Leaving refs/%s: another delivery to this job has replaced it.", ref)
		return nil
	}
	return d.GitHub.DeleteRef(ref)
}

// putRef creates the ref. After a failure that does not say whether GitHub
// created it (a lost answer, Ctrl-C), it looks: nothing may stay behind
// unnoticed.
func (d *deliverer) putRef(ctx context.Context, ref, sha string) error {
	err := d.GitHub.CreateRef(ref, sha)
	if err == nil || github.RefExists(err) {
		return err
	}
	if _, transient := github.Transient(err); !transient && !errors.Is(err, context.Canceled) {
		return err
	}
	if now, readErr := d.GitHub.RefSHA(ref); readErr != nil || now != sha {
		return err
	}
	if ctx.Err() == nil {
		return nil // it was created
	}
	if delErr := d.GitHub.DeleteRef(ref); delErr != nil {
		d.logf("Could not delete refs/%s: %v (delete it by hand)", ref, delErr)
	}
	return err
}

// createRef publishes the payload ref. The ref name follows from the job,
// so one that exists is left over from an interrupted delivery, or belongs
// to another delivery in progress, or was planted (the runner refuses
// payloads no maintainer signed): deliver offers to replace it.
func (d *deliverer) createRef(ctx context.Context, job *github.Job, ref, sha string) error {
	err := d.putRef(ctx, ref, sha)
	if err == nil {
		return nil
	}
	if !github.RefExists(err) {
		return fmt.Errorf("publish refs/%s: %w", ref, err)
	}
	d.askMu.Lock()
	err = d.confirm(ctx, fmt.Sprintf("refs/%s for job %q exists already (left over from an interrupted delivery, or another delivery is in progress). Replace it?", ref, job.Name))
	d.askMu.Unlock()
	if err != nil {
		return err
	}
	if err := d.GitHub.DeleteRef(ref); err != nil {
		return fmt.Errorf("delete the old refs/%s: %w", ref, err)
	}
	if err := d.putRef(ctx, ref, sha); err != nil {
		return fmt.Errorf("publish refs/%s: %w", ref, err)
	}
	d.logf("Replaced the old refs/%s.", ref)
	return nil
}

// findAck looks for the job's acknowledgement. Artifacts that do not fit
// are remembered in rejected and reported once.
func (d *deliverer) findAck(run *github.Run, b delivery.Binding, nonce string, rejected map[int64]bool) (bool, error) {
	artifacts, err := d.GitHub.Artifacts(run.ID, delivery.AckArtifact(b.CheckRunID))
	if err != nil {
		return false, fmt.Errorf("list the run's artifacts: %w", err)
	}
	for _, a := range artifacts {
		if rejected[a.ID] {
			continue
		}
		data, err := d.GitHub.ArtifactFile(a.ID, delivery.AckFile)
		if github.NotFound(err) {
			// Listed, but not downloadable yet (seen right after the
			// upload): look again at the next poll, until the deadline.
			continue
		}
		if err != nil && !errors.Is(err, github.ErrBadArtifact) {
			return false, fmt.Errorf("download artifact %s: %w", a.Name, err)
		}
		// Any job of the run can upload an artifact by this name: one that
		// does not fit is ignored, not taken as an answer.
		if err == nil {
			err = checkAck(data, b, nonce)
		}
		if err != nil {
			rejected[a.ID] = true
			d.logf("Ignoring acknowledgement artifact %d: %v", a.ID, err)
			continue
		}
		return true, nil
	}
	return false, nil
}
