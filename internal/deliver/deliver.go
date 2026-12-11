// Package deliver implements the maintainer side of a delivery (SPEC.md
// sections 5.3, 6.3 and 7).
package deliver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/delivery"
	"github.com/gesellix/release-it/internal/github"
	"github.com/gesellix/release-it/internal/oidc"
	"github.com/gesellix/release-it/internal/profiles"
	"github.com/gesellix/release-it/internal/vault"
)

// GitHub is the part of the GitHub API deliver needs, bound to one
// repository.
type GitHub interface {
	RepoID() (string, error)
	Run(id int64) (*github.Run, error)
	ActiveRuns() ([]github.Run, error)
	Artifacts(runID int64, name string) ([]github.Artifact, error)
	ArtifactFile(artifactID int64, file string) ([]byte, error)
	PendingDeployments(runID int64) ([]github.PendingDeployment, error)
	ApproveDeployment(runID, environmentID int64, comment string) error
	CreateBlob(data []byte) (string, error)
	CreateRef(ref, sha string) error
	DeleteRef(ref string) error
}

// Deps are deliver's collaborators, replaceable in tests.
type Deps struct {
	GitHub   GitHub
	Profiles *profiles.Set
	Vault    *vault.Vault
	// Identity decrypts the maintainer's identity; called once, when the
	// first secret is needed (it asks for the passphrase).
	Identity func() (age.Identity, error)
	KeySet   func(context.Context) (oidc.KeySet, error)
	Confirm  func(question string) (bool, error)
	Out      io.Writer
	Now      func() time.Time
	Sleep    func(context.Context, time.Duration) error
}

// Options control one delivery.
type Options struct {
	RunID    int64 // 0: find the waiting run
	Yes      bool  // do not ask before approving and delivering
	Timeout  time.Duration
	Interval time.Duration
}

type deliverer struct {
	Deps
	opts     Options
	identity age.Identity
}

func (d *deliverer) logf(format string, args ...any) {
	fmt.Fprintf(d.Out, format+"\n", args...)
}

func (d *deliverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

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

func (d *deliverer) confirm(question string) error {
	if d.opts.Yes {
		return nil
	}
	ok, err := d.Confirm(question)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("stopped, nothing was delivered")
	}
	return nil
}

// Deliver runs one delivery.
func Deliver(ctx context.Context, deps Deps, opts Options) error {
	d := &deliverer{Deps: deps, opts: opts}
	run, err := d.pickRun()
	if err != nil {
		return err
	}
	d.logf("Run %d (attempt %d): %s, %s on %s by %s\n  %s", run.ID, run.Attempt, run.Workflow(), run.Event, run.HeadBranch, run.Actor.Login, run.HTMLURL)

	if err := d.approve(run); err != nil {
		return err
	}
	requests, err := d.waitForRequests(ctx, run)
	if err != nil {
		return err
	}
	for _, req := range requests {
		if err := d.deliverOne(ctx, run, req); err != nil {
			return fmt.Errorf("job %s: %w", req.Job, err)
		}
	}
	return nil
}

func (d *deliverer) pickRun() (*github.Run, error) {
	if d.opts.RunID != 0 {
		run, err := d.GitHub.Run(d.opts.RunID)
		if err != nil {
			return nil, err
		}
		if !run.Active() {
			return nil, fmt.Errorf("run %d is %s, not waiting or in progress", run.ID, run.Status)
		}
		return run, nil
	}
	runs, err := d.GitHub.ActiveRuns()
	if err != nil {
		return nil, err
	}
	workflows := map[string]bool{}
	for _, w := range d.Profiles.Workflows() {
		workflows[w] = true
	}
	seen := map[int64]bool{}
	var candidates []github.Run
	for _, r := range runs {
		if workflows[r.Workflow()] && !seen[r.ID] {
			seen[r.ID] = true
			candidates = append(candidates, r)
		}
	}
	switch len(candidates) {
	case 0:
		return nil, errors.New("no waiting or running run of a workflow in .release-it/delivery (pass --run)")
	case 1:
		return &candidates[0], nil
	default:
		var lines []string
		for _, r := range candidates {
			lines = append(lines, fmt.Sprintf("  %d  %s  %s  %s", r.ID, r.Workflow(), r.HeadBranch, r.Status))
		}
		return nil, fmt.Errorf("several runs are active, pass --run with one of:\n%s", strings.Join(lines, "\n"))
	}
}

// approve approves a pending deployment when the Environment has required
// reviewers. Without them there is nothing pending, and the delivery itself
// is the approval.
func (d *deliverer) approve(run *github.Run) error {
	pending, err := d.GitHub.PendingDeployments(run.ID)
	if err != nil {
		return err
	}
	for _, p := range pending {
		if !p.CanApprove {
			d.logf("The run waits for approval of environment %s, which you cannot give.", p.EnvironmentName)
			continue
		}
		if err := d.confirm(fmt.Sprintf("Approve the deployment of run %d to environment %s?", run.ID, p.EnvironmentName)); err != nil {
			return err
		}
		if err := d.GitHub.ApproveDeployment(run.ID, p.EnvironmentID, "approved with release-it deliver"); err != nil {
			return err
		}
		d.logf("Approved environment %s.", p.EnvironmentName)
	}
	return nil
}

// waitForRequests waits until the run has published at least one request
// that has not been acknowledged yet.
func (d *deliverer) waitForRequests(ctx context.Context, run *github.Run) ([]*delivery.Request, error) {
	deadline := d.now().Add(d.opts.Timeout)
	announced := false
	for {
		reqs, err := d.openRequests(run)
		if err != nil {
			return nil, err
		}
		if len(reqs) > 0 {
			return reqs, nil
		}
		if !announced {
			d.logf("Waiting for the run to ask for secrets...")
			announced = true
		}
		if d.now().After(deadline) {
			return nil, fmt.Errorf("the run asked for no secrets within %s", d.opts.Timeout)
		}
		if err := d.sleep(ctx, d.opts.Interval); err != nil {
			return nil, err
		}
	}
}

func (d *deliverer) openRequests(run *github.Run) ([]*delivery.Request, error) {
	artifacts, err := d.GitHub.Artifacts(run.ID, "")
	if err != nil {
		return nil, err
	}
	acked := map[string]bool{}
	for _, a := range artifacts {
		if job, ok := strings.CutPrefix(a.Name, "release-it-ack-"); ok {
			acked[job] = true
		}
	}
	var out []*delivery.Request
	for _, a := range artifacts {
		job, ok := strings.CutPrefix(a.Name, "release-it-request-")
		if !ok || a.Expired || acked[job] {
			continue
		}
		data, err := d.GitHub.ArtifactFile(a.ID, delivery.RequestFile)
		if err != nil {
			return nil, err
		}
		req, err := delivery.ParseRequest(data)
		if err != nil {
			return nil, fmt.Errorf("artifact %s: %w", a.Name, err)
		}
		if req.Job != job {
			return nil, fmt.Errorf("artifact %s holds a request of job %s", a.Name, req.Job)
		}
		out = append(out, req)
	}
	return out, nil
}

func (d *deliverer) deliverOne(ctx context.Context, run *github.Run, req *delivery.Request) error {
	profile, ok := d.Profiles.Find(run.Workflow(), req.Job)
	if !ok {
		return fmt.Errorf("no profile in .release-it/delivery for job %s of %s", req.Job, run.Workflow())
	}
	claims, err := d.checkToken(ctx, run, req, profile)
	if err != nil {
		return err
	}
	var denied []string
	for _, s := range req.Secrets {
		if !profile.Allows(s) {
			denied = append(denied, s)
		}
	}
	if len(denied) > 0 {
		return fmt.Errorf("profile [%s] does not allow %s", profile.Name, strings.Join(denied, ", "))
	}

	d.logf("\nVerified: the key belongs to run %s attempt %s, job %s (profile [%s]).", claims.RunID, claims.RunAttempt, req.Job, profile.Name)
	d.logf("  workflow  %s at %s", claims.WorkflowRef, claims.WorkflowSHA)
	d.logf("  ref       %s (%s), event %s, by %s", claims.Ref, claims.RefType, claims.EventName, claims.Actor)
	d.logf("  env       %s", claims.Environment)
	d.logf("  secrets   %s", strings.Join(req.Secrets, ", "))
	if err := d.confirm("Deliver these secrets to this run?"); err != nil {
		return err
	}

	payload := delivery.Payload{
		Binding: delivery.Binding{RunID: claims.RunID, RunAttempt: claims.RunAttempt, Job: req.Job},
		Secrets: map[string][]byte{},
	}
	for _, name := range req.Secrets {
		value, err := d.secret(name)
		if err != nil {
			return err
		}
		payload.Secrets[name] = value
	}
	sealed, err := delivery.Seal(payload, req.Recipient)
	if err != nil {
		return err
	}
	return d.publish(ctx, run, payload.Binding, sealed)
}

func (d *deliverer) checkToken(ctx context.Context, run *github.Run, req *delivery.Request, profile *profiles.Profile) (*oidc.Claims, error) {
	keys, err := d.KeySet(ctx)
	if err != nil {
		return nil, err
	}
	claims, err := oidc.Verify(req.IDToken, keys)
	if err != nil {
		return nil, err
	}
	repoID, err := d.GitHub.RepoID()
	if err != nil {
		return nil, err
	}
	// Fresh state: whether the run is still active decides about an expired
	// token, and its current attempt must be the token's.
	current, err := d.GitHub.Run(run.ID)
	if err != nil {
		return nil, err
	}
	want := oidc.Expect{
		Recipient:    req.Recipient,
		RepositoryID: repoID,
		RunID:        strconv.FormatInt(current.ID, 10),
		RunAttempt:   strconv.Itoa(current.Attempt),
		Environment:  profile.Environment,
		Workflow:     profile.Workflow,
		RefPatterns:  profile.Refs,
	}
	if err := oidc.Check(claims, want, d.now(), current.Active()); err != nil {
		return nil, err
	}
	return claims, nil
}

func (d *deliverer) secret(name string) ([]byte, error) {
	if d.identity == nil {
		id, err := d.Identity()
		if err != nil {
			return nil, err
		}
		d.identity = id
	}
	return d.Vault.Get(name, d.identity)
}

// publish writes the payload ref, waits for the acknowledgement, and deletes
// the ref in every case.
func (d *deliverer) publish(ctx context.Context, run *github.Run, b delivery.Binding, sealed []byte) (err error) {
	sha, err := d.GitHub.CreateBlob(sealed)
	if err != nil {
		return err
	}
	ref := delivery.PayloadRef(b.RunID, b.RunAttempt, b.Job)
	if err := d.GitHub.CreateRef(ref, sha); err != nil {
		return fmt.Errorf("publish refs/%s (left over from an earlier attempt? delete it and retry): %w", ref, err)
	}
	defer func() {
		if delErr := d.GitHub.DeleteRef(ref); delErr != nil {
			d.logf("Could not delete refs/%s: %v (delete it by hand)", ref, delErr)
			if err == nil {
				err = delErr
			}
		}
	}()
	d.logf("Published the encrypted payload, waiting for the run to confirm...")

	deadline := d.now().Add(d.opts.Timeout)
	for {
		artifacts, err := d.GitHub.Artifacts(run.ID, delivery.AckArtifact(b.Job))
		if err != nil {
			return err
		}
		for _, a := range artifacts {
			data, err := d.GitHub.ArtifactFile(a.ID, delivery.AckFile)
			if err != nil {
				return err
			}
			if err := checkAck(data, b); err != nil {
				return err
			}
			d.logf("Delivered: the run confirmed receipt.")
			return nil
		}
		if d.now().After(deadline) {
			return fmt.Errorf("the run did not confirm within %s", d.opts.Timeout)
		}
		if err := d.sleep(ctx, d.opts.Interval); err != nil {
			return err
		}
	}
}
