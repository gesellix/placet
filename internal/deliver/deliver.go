// Package deliver implements the maintainer side of a delivery (spec-v1.md
// sections 5.3, 6.3 and 7).
package deliver

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	"github.com/gesellix/placet/internal/signing"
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
	CommitTags(sha string) ([]string, error)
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
	Maintainers signing.Verifier
	// Identity decrypts the maintainer's identity; called for each secret
	// from the repository vault (it asks for the passphrase the first time,
	// and keeps what it needs until Forget).
	Identity func() (age.Identity, error)
	// Signer returns the maintainer's login and signing key, which sign the
	// payload for runners that check it (request format 2). It may share
	// the unlocked identity with Identity.
	Signer  func() (signing.Signer, error)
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
	// noted holds what was said already (see once); guarded by notedMu.
	notedMu sync.Mutex
	noted   map[string]bool
	// takenUp holds the check runs this deliver serves or has served, whose
	// acknowledgement is therefore no surprise.
	takenUp map[string]bool

	// releaseTags holds the possible tags of runs of release events, by run
	// ID (see tagsOfRelease); guarded by tagsMu.
	tagsMu      sync.Mutex
	releaseTags map[int64][]string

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
	// requests holds the downloaded requests by artifact ID; an artifact
	// does not change, so following a tag need not download it every round.
	requests map[int64]*delivery.Request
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

// once reports whether key comes up for the first time, for messages that
// would otherwise repeat every round.
func (d *deliverer) once(key string) bool {
	d.notedMu.Lock()
	defer d.notedMu.Unlock()
	if d.noted[key] {
		return false
	}
	d.noted[key] = true
	return true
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
	d := &deliverer{Deps: deps, opts: opts, skipped: map[int64]bool{}, requests: map[int64]*delivery.Request{}, noted: map[string]bool{}, takenUp: map[string]bool{}, agreed: map[string]bool{}, releaseTags: map[int64][]string{}}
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
	d.logf("Run %d (attempt %d): %s, %s on %s by %s\n  %s", run.ID, run.Attempt, run.Workflow(), run.Event, d.shownRef(run), run.Actor.Login, run.HTMLURL)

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
