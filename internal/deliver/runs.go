package deliver

// Choosing the run, and approving its environments.

import (
	"context"
	"fmt"
	"strings"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/profiles"
)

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
	// Listing the active runs takes several requests, so it uses the longer
	// ScanInterval, to stay within the login's rate limit.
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
		if err := d.sleep(ctx, poll.limit(max(wait, d.opts.ScanInterval))); err != nil {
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
		// p was read after run, so it may belong to a re-run that started in
		// between, and the approval at the start does not cover that one.
		current, err := d.GitHub.Run(run.ID)
		if err != nil {
			return fmt.Errorf("read run %d before approving environment %s: %w", run.ID, p.EnvironmentName, err)
		}
		if !d.approvedEnv(current, p.EnvironmentName) {
			return nil // the next round sees the new attempt, and asks
		}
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
