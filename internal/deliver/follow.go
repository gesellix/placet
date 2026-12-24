package deliver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/profiles"
)

// followed is a run of the tag that deliver follows.
type followed struct {
	run github.Run
	// firstAttempt is the attempt deliver first saw; the approval at the
	// start covers only that one.
	firstAttempt int
	// started holds the check runs whose request was taken up, so that each
	// job is served once, whatever the outcome; only after a temporary
	// error, before anything was published, it is served again. Guarded by
	// follower.mu.
	started map[string]bool
	// asked holds the environments (approvalKey) that are being approved
	// or whose approval was declined or failed for good; they are not tried
	// again every round. Guarded by follower.mu.
	asked map[string]bool
	// rounds counts how often the run was served.
	rounds int
}

// approvalEvery is how many rounds pass between looks for a pending
// approval while GitHub does not call the run waiting: another job of it
// may still be in progress.
const approvalEvery = 3

// follower follows the runs of one tag (deliver --tag).
type follower struct {
	d         *deliverer
	tag, sha  string
	workflows map[string]bool
	// atStart holds the attempt of every run of the tag that was there
	// before the question at the start.
	atStart map[int64]int

	mu   sync.Mutex // guards runs, said and the maps in them
	runs map[int64]*followed

	wg        sync.WaitGroup
	resMu     sync.Mutex // guards the fields below
	errs      []error
	delivered int
	inFlight  int
	// retrying holds the last temporary error of jobs that are tried again.
	retrying map[string]error

	said map[string]string // the last error per topic, said once while it lasts
}

// follow serves every run of a profiled workflow for the tag's commit,
// each job once, as it asks: one approval at the start covers the profiles
// that allow the tag, for this commit and the attempt of each run seen
// first. A newer attempt (a re-run) and a profile outside that list are
// asked for job by job. Runs started by hand after that question are not
// followed: whoever starts one chooses its inputs, and the maintainer may
// have left the terminal, so asking would not help. It ends when every run it follows has ended and
// every delivery is done, or at FollowTimeout.
func (d *deliverer) follow(ctx context.Context) error {
	f := &follower{d: d, tag: d.opts.Tag, workflows: map[string]bool{}, atStart: map[int64]int{}, runs: map[int64]*followed{}, retrying: map[string]error{}, said: map[string]string{}}
	ref := "refs/tags/" + f.tag
	sha, err := d.GitHub.TagCommit(f.tag)
	if err != nil {
		return fmt.Errorf("read tag %s: %w", f.tag, err)
	}
	f.sha = sha
	var allowed []*profiles.Profile
	for _, p := range d.Profiles.Profiles() {
		if p.MatchesRef(ref) {
			allowed = append(allowed, p)
			f.workflows[p.Workflow] = true
		}
	}
	if len(allowed) == 0 {
		return fmt.Errorf("no profile in .placet/delivery allows %s", ref)
	}
	manual, err := f.listAtStart(ctx)
	if err != nil {
		return err
	}
	if err := d.approveUpFront(ctx, f.tag, sha, allowed, manual); err != nil {
		return err
	}
	f.cover(allowed)

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(errFollowEnded)
	err = f.loop(ctx)
	cancel(errFollowEnded)
	f.wg.Wait()
	f.resMu.Lock()
	defer f.resMu.Unlock()
	d.logf("\nDelivered to %d job(s) of %d run(s) of %s.", f.delivered, len(f.runs), f.tag)
	for _, id := range sortedKeys(f.retrying) {
		f.errs = append(f.errs, f.retrying[id])
	}
	if err == nil && f.delivered == 0 && len(f.errs) == 0 && !d.ackedSeen {
		err = fmt.Errorf("the runs of %s ended without asking for secrets", f.tag)
	}
	return errors.Join(append([]error{err}, f.errs...)...)
}

// errFollowEnded is why deliveries still in progress stop when following
// ends by itself, not by Ctrl-C.
var errFollowEnded = errors.New("deliver stopped following the tag")

// cover sets what the approval at the start covers: the allowed profiles
// and their environments, for runs of this commit in the attempt seen first.
// A job must also run on the tag itself, not on a branch of the same name.
func (f *follower) cover(allowed []*profiles.Profile) {
	profileNames := map[string]bool{}
	envs := map[string]bool{}
	for _, p := range allowed {
		profileNames[p.Name] = true
		envs[p.Environment] = true
	}
	f.d.covered = func(v *verified) bool {
		return profileNames[v.profile.Name] && v.claims.Ref == "refs/tags/"+f.tag && f.firstSeen(v.run)
	}
	f.d.approvedEnv = func(run *github.Run, env string) bool {
		return envs[env] && f.firstSeen(run)
	}
}

// firstSeen reports whether run is of the tag's commit, in the attempt
// deliver saw first.
func (f *follower) firstSeen(run *github.Run) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.runs[run.ID]
	return r != nil && run.HeadSHA == f.sha && run.Attempt == r.firstAttempt
}

const stoppedFollowing = "deliveries in progress were stopped and their payload refs removed"

// loop lists the commit's runs until all have ended and every delivery is
// done.
func (f *follower) loop(ctx context.Context) error {
	d := f.d
	scan := max(d.opts.ScanInterval, d.opts.Interval)
	start := d.now()
	appearBy, deadline := start.Add(d.opts.Timeout), start.Add(d.opts.FollowTimeout)
	announced := false
	// Until a run is there, the wait ends at appearBy.
	poll := d.poller(appearBy)
	if deadline.Before(appearBy) {
		poll.deadline = deadline
	}
	for {
		list, listErr := f.tagRuns()
		wait, err := poll.next(listErr)
		if err != nil {
			return stopped(err, stoppedFollowing)
		}
		for _, r := range list {
			if fr := f.track(r); fr != nil && r.Active() {
				f.serve(ctx, fr, r)
			}
		}
		switch {
		case f.count() == 0:
			if !announced {
				d.logf("Waiting up to %s for a run of %s to start (Ctrl-C to stop)...", words(d.opts.Timeout), strings.Join(sortedKeys(f.workflows), ", "))
				announced = true
			}
			if poll.expired() {
				return poll.timeout(fmt.Errorf("no run of a workflow in .placet/delivery started for %s within %s", f.tag, words(d.opts.Timeout)))
			}
		case listErr == nil && f.done():
			return nil
		default:
			poll.deadline = deadline
		}
		f.forgetWhenDue()
		if !d.now().Before(deadline) {
			return fmt.Errorf("stopped following %s after %s", f.tag, words(d.opts.FollowTimeout))
		}
		if err := d.sleep(ctx, poll.limit(max(wait, scan))); err != nil {
			return stopped(err, stoppedFollowing)
		}
	}
}

// byHand is the event of a run someone started by hand (or through the API)
// with inputs of their choice.
const byHand = "workflow_dispatch"

// ofTag reports whether r is a run of the tag that a profile may serve, not
// one of another workflow, of the same commit on a branch, or of a pull
// request. A release run that may belong to another tag of the commit is not:
// the approval at the start is for this tag only.
func (f *follower) ofTag(r *github.Run) (bool, error) {
	if !f.workflows[r.Workflow()] || isPullRequest(r.Event) {
		return false, nil
	}
	if r.Event != releaseEvent {
		return r.HeadBranch == f.tag, nil
	}
	tags, err := f.d.tagsOfRelease(r)
	if err != nil {
		return false, err
	}
	if !slices.Contains(tags, f.tag) {
		return false, nil
	}
	if len(tags) > 1 {
		if key := fmt.Sprintf("unclear/%d", r.ID); r.Active() && !f.d.noted[key] {
			f.d.noted[key] = true
			f.d.logf("\nSkipping run %d: its release is of %s. To serve it: placet deliver --run %d\n  %s", r.ID, f.d.shownRef(r), r.ID, r.HTMLURL)
		}
		return false, nil
	}
	return true, nil
}

// tagRuns lists the runs of the tag. With an error, it returns those it
// could tell.
func (f *follower) tagRuns() ([]github.Run, error) {
	list, err := f.d.GitHub.CommitRuns(f.sha)
	if err != nil {
		return nil, fmt.Errorf("list the runs of commit %s: %w", f.sha, err)
	}
	var runs []github.Run
	for _, r := range list {
		ok, e := f.ofTag(&r)
		if e != nil {
			err = e
		}
		if ok {
			runs = append(runs, r)
		}
	}
	return runs, err
}

// listAtStart notes the runs that are there before the question at the
// start, and returns the active ones that were started by hand.
func (f *follower) listAtStart(ctx context.Context) ([]github.Run, error) {
	d := f.d
	poll := d.poller(d.now().Add(d.opts.Timeout))
	for {
		list, err := f.tagRuns()
		if err == nil {
			var manual []github.Run
			for _, r := range list {
				f.atStart[r.ID] = r.Attempt
				if r.Event == byHand && r.Active() {
					manual = append(manual, r)
				}
			}
			return manual, nil
		}
		wait, err := poll.next(err)
		if err != nil {
			return nil, stopped(err, "nothing was delivered")
		}
		if poll.expired() {
			return nil, poll.timeout(fmt.Errorf("the runs of %s could not be listed within %s", f.tag, words(d.opts.Timeout)))
		}
		if err := d.sleep(ctx, wait); err != nil {
			return nil, stopped(err, "nothing was delivered")
		}
	}
}

// track records a run of the tag; runs started by hand since the question at
// the start give nil.
func (f *follower) track(r github.Run) *followed {
	first, known := f.atStart[r.ID]
	if !known {
		if r.Event == byHand {
			if key := fmt.Sprintf("byhand/%d", r.ID); r.Active() && !f.d.noted[key] {
				f.d.noted[key] = true
				f.d.logf("\nSkipping run %d: %s started it by hand after your approval. To serve it: placet deliver --run %d\n  %s", r.ID, r.Actor.Login, r.ID, r.HTMLURL)
			}
			return nil
		}
		first = r.Attempt
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fr := f.runs[r.ID]
	switch {
	case fr == nil:
		fr = &followed{firstAttempt: first, started: map[string]bool{}, asked: map[string]bool{}}
		f.runs[r.ID] = fr
		f.d.logf("\nFollowing run %d (attempt %d): %s, %s on %s by %s\n  %s", r.ID, r.Attempt, r.Workflow(), r.Event, f.d.shownRef(&r), r.Actor.Login, r.HTMLURL)
	case r.Attempt != fr.run.Attempt:
		f.d.logf("\nRun %d started attempt %d; its jobs are asked for one by one.", r.ID, r.Attempt)
	}
	fr.run = r
	return fr
}

// serve approves the run's environment if it waits for that, and starts a
// delivery for every job that asks for the first time.
func (f *follower) serve(ctx context.Context, fr *followed, run github.Run) {
	d := f.d
	if run.Status == "waiting" || fr.rounds%approvalEvery == 0 {
		f.approve(ctx, fr, &run)
	}
	fr.rounds++
	requests, err := d.openRequests(&run)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		f.tryAgain(fmt.Sprintf("requests/%d", run.ID), fmt.Errorf("run %d: %w", run.ID, err))
		return
	}
	f.worked(fmt.Sprintf("requests/%d", run.ID))
	for _, req := range requests {
		if !f.mark(fr.started, req.checkRunID) {
			continue
		}
		d.takenUp[req.checkRunID] = true
		f.resMu.Lock()
		f.inFlight++
		f.resMu.Unlock()
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			err := d.deliverOne(ctx, &run, req)
			f.resMu.Lock()
			defer f.resMu.Unlock()
			f.inFlight--
			if canRetry(err) && ctx.Err() == nil {
				err = fmt.Errorf("run %d, check run %s: %w", run.ID, req.checkRunID, err)
				d.logf("%v (nothing was published, trying again)", err)
				f.retrying[req.checkRunID] = err
				f.unmark(fr.started, req.checkRunID)
				return
			}
			delete(f.retrying, req.checkRunID)
			if err != nil {
				err = fmt.Errorf("run %d, check run %s: %w", run.ID, req.checkRunID, jobStopped(ctx, err))
				d.logf("%v", err)
				f.errs = append(f.errs, err)
				return
			}
			f.delivered++
		}()
	}
}

// jobStopped is stopped for one job of a followed tag.
func jobStopped(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) && errors.Is(context.Cause(ctx), errFollowEnded) {
		return fmt.Errorf("%w before this job was done, the payload ref was removed", errFollowEnded)
	}
	return stopped(err, "the payload ref was removed")
}

// mark takes something up; false if it was taken up already.
func (f *follower) mark(taken map[string]bool, key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if taken[key] {
		return false
	}
	taken[key] = true
	return true
}

// unmark lets it be taken up again.
func (f *follower) unmark(taken map[string]bool, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(taken, key)
}

// tryAgain reports an error that is left to the next round, once while it
// lasts.
func (f *follower) tryAgain(topic string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if msg := err.Error(); msg != f.said[topic] {
		f.d.logf("%v (trying again)", err)
		f.said[topic] = msg
	}
}

// worked ends a topic of tryAgain.
func (f *follower) worked(topic string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.said, topic)
}

// approve approves the environments the run waits for. A temporary error is
// left to the next round; a refusal or another error ends it for that
// environment and attempt.
func (f *follower) approve(ctx context.Context, fr *followed, run *github.Run) {
	d := f.d
	topic := fmt.Sprintf("approvals/%d", run.ID)
	pending, err := d.GitHub.PendingDeployments(run.ID)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		f.tryAgain(topic, fmt.Errorf("run %d: list pending deployments: %w", run.ID, err))
		return
	}
	for _, p := range pending {
		key := approvalKey(run, p.EnvironmentName)
		if !f.mark(fr.asked, key) {
			continue
		}
		if p.CanApprove && !d.approvedEnv(run, p.EnvironmentName) {
			// May ask: the loop goes on meanwhile.
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				f.approveOne(ctx, fr, run, p, topic)
			}()
			continue
		}
		f.approveOne(ctx, fr, run, p, topic)
	}
}

func (f *follower) approveOne(ctx context.Context, fr *followed, run *github.Run, p github.PendingDeployment, topic string) {
	key := approvalKey(run, p.EnvironmentName)
	err := f.d.approveEnvironment(ctx, run, p)
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		// Another reviewer's turn, or approved: look again next round.
		f.unmark(fr.asked, key)
		f.worked(topic)
		return
	}
	err = fmt.Errorf("run %d: %w", run.ID, err)
	if _, transient := github.Transient(err); transient {
		f.unmark(fr.asked, key)
		f.tryAgain(topic, err)
		return
	}
	f.d.logf("%v\n  Not asking again; to approve it anyway: %s", err, run.HTMLURL)
	f.resMu.Lock()
	defer f.resMu.Unlock()
	f.errs = append(f.errs, err)
}

// forgetWhenDue wipes the kept passphrases once they have been kept for
// KeepUnlocked. While a job is reading its secrets, that is left to the next
// round; an open question does not delay it.
func (f *follower) forgetWhenDue() {
	d := f.d
	if d.opts.KeepUnlocked <= 0 {
		return
	}
	if !d.secretsMu.TryLock() {
		return
	}
	defer d.secretsMu.Unlock()
	if d.unlockedAt.IsZero() || !d.now().After(d.unlockedAt.Add(d.opts.KeepUnlocked)) {
		return
	}
	d.forget()
	d.unlockedAt = time.Time{}
	d.logf("\nForgot the passphrases after %s (--keep-unlocked); a job that asks later needs them again.", words(d.opts.KeepUnlocked))
}

func (f *follower) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.runs)
}

// done reports whether every followed run has ended and no delivery is
// still going.
func (f *follower) done() bool {
	f.mu.Lock()
	for _, r := range f.runs {
		if r.run.Active() {
			f.mu.Unlock()
			return false
		}
	}
	f.mu.Unlock()
	f.resMu.Lock()
	defer f.resMu.Unlock()
	return f.inFlight == 0
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// approveUpFront shows what following the tag may deliver, asks once, and
// then unlocks everything that needs a passphrase and reads each secret once
// (the values are discarded), so that a wrong passphrase or a broken vault
// command shows now and not while a job waits.
func (d *deliverer) approveUpFront(ctx context.Context, tag, sha string, allowed []*profiles.Profile, manual []github.Run) error {
	d.logf("Tag %s, commit %s. These profiles allow it:", tag, sha)
	seen := map[string]bool{}
	var names []string
	for _, p := range allowed {
		d.logf("  [%s] %s, job %q, environment %s: %s", p.Name, p.Workflow, p.Job, p.Environment, strings.Join(p.Secrets, ", "))
		for _, s := range p.Secrets {
			if !seen[s] {
				seen[s] = true
				names = append(names, s)
			}
		}
	}
	sources := map[string]*localvault.Entry{}
	var readable []string
	for _, name := range names {
		src, err := d.plan([]string{name})
		if err != nil {
			// A secret no vault has is reported, not fatal: a profile whose
			// job does not ask for it (or does not run) needs nothing. One
			// that is in several vaults stops here.
			if errors.As(err, new(noVaultError)) {
				d.logf("  missing   %s is in no vault; a job that asks for it gets nothing", name)
				continue
			}
			return err
		}
		if e := src[name]; e != nil {
			sources[name] = e
			d.logf("  local     %s from local vault %s", name, e.Vault.Name)
		}
		readable = append(readable, name)
	}
	if len(manual) > 0 {
		d.logf("\nStarted by hand already, and covered by your approval:")
		for _, r := range manual {
			d.logf("  run %d by %s: %s\n    %s", r.ID, r.Actor.Login, r.Workflow(), r.HTMLURL)
		}
	}
	d.logf("\nRuns that someone starts by hand from now on are skipped.")
	keep := "until it ends"
	if d.opts.KeepUnlocked > 0 {
		keep = fmt.Sprintf("for up to %s (--keep-unlocked), or until it ends", words(d.opts.KeepUnlocked))
	}
	// The line with the duration stands alone, so its length does not move
	// the other breaks; the continuation lines hang under the text.
	d.logf("\nNote: to serve jobs that ask later, deliver keeps your identity and the\n"+
		"      passphrases of local vaults in memory,\n"+
		"      %s:\n"+
		"      encrypted, in locked memory where the system allows it. A program\n"+
		"      that can read this process's memory could still get them. Use a\n"+
		"      vault that holds only this project's release secrets.\n", keep)
	if err := d.confirm(ctx, fmt.Sprintf("Deliver these secrets to the jobs of these profiles for commit %s, each job once, as they ask?", sha)); err != nil {
		return err
	}
	if d.Signer != nil {
		if _, err := d.Signer(); err != nil {
			return err
		}
	}
	for _, name := range readable {
		value, err := d.secret(ctx, name, sources[name])
		clear(value)
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
	}
	d.secretsMu.Lock()
	d.unlockedAt = d.now()
	d.secretsMu.Unlock()
	if len(readable) > 0 {
		d.logf("Read %d secret(s) once to check them; the values were discarded.", len(readable))
	}
	if d.Limited != nil {
		if err := d.Limited(); err != nil {
			d.logf("Warning: memory protection is limited (%v); the passphrases are kept in plain memory.", err)
		}
	}
	return nil
}
