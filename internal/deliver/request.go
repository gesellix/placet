package deliver

// A job's request: finding it, and checking it against its token and its
// profile.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/oidc"
	"github.com/gesellix/placet/internal/profiles"
)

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
		if req := d.requests[a.ID]; req != nil {
			out = append(out, pending{checkRunID: id, req: req})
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
		d.requests[a.ID] = req
		out = append(out, pending{checkRunID: id, req: req})
	}
	return out, nil
}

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

// checkRequest verifies the token, finds the job it belongs to through the
// API, picks the profile for that job's real name, and checks the token
// against the profile.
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
