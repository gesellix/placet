package deliver

// Publishing the payload as a ref, and waiting for the acknowledgement.

import (
	"context"
	"errors"
	"fmt"

	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/github"
)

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
