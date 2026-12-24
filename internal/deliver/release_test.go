package deliver_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/github"
)

// releaseOnMain makes run 100 one of a published release that GitHub lists
// with the release's target branch instead of its tag (placet#194).
func (s *setup) releaseOnMain() {
	s.gh.setRun(100, func(r *github.Run) { r.Event, r.HeadBranch = "release", "main" })
}

// serveAfterApproval plays the job behind the Environment.
func (s *setup) serveAfterApproval(t *testing.T) {
	t.Helper()
	for s.approvals() == 0 {
		time.Sleep(time.Millisecond)
	}
	s.gh.setRun(100, func(r *github.Run) { r.Status = "in_progress" })
	if s.startJob(t, job{"100", "1", "555", ".github/workflows/release.yml"}, "keystore")() == nil {
		s.endRun(100)
	}
}

// The only tag of the commit is the release's: all ways to choose the run
// serve it, and approve its Environment. A temporary error does not matter.
func TestDeliverFindsTheTagOfARelease(t *testing.T) {
	run := opts
	run.RunID = 100
	for name, tc := range map[string]struct {
		opts deliver.Options
		asks int
		fail map[string][]error
	}{
		"--tag":                  {followOpts, 1, map[string][]error{"RefSHA": {apiError(502)}, "CommitTags": {apiError(502)}}},
		"--run":                  {run, 2, nil},
		"the only active run":    {opts, 2, nil},
		"found after API errors": {opts, 2, map[string][]error{"RefSHA": {apiError(502)}, "CommitTags": {apiError(502)}}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSetup(t)
			s.waitForApproval()
			s.releaseOnMain()
			s.gh.tags["v1.2.2"] = "older"
			s.gh.fail = tc.fail
			deps := s.deps(t)
			out := &syncWriter{w: &bytes.Buffer{}}
			deps.Out = out
			asked := 0
			deps.Confirm = func(string) (bool, error) { asked++; return true, nil }
			go s.serveAfterApproval(t)
			if err := deliver.Deliver(context.Background(), deps, tc.opts); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if asked != tc.asks || s.approvals() != 1 || len(s.refsEver()) != 1 {
				t.Fatalf("asked %d, approved %d, refs %v\n%s", asked, s.approvals(), s.refsEver(), out.String())
			}
			if !strings.Contains(out.String(), "release on v1.2.3 by") {
				t.Fatalf("the tag is not shown:\n%s", out.String())
			}
		})
	}
}

// With several tags on the commit, the approval for one tag does not cover
// a run that may be another's.
func TestFollowSkipsAReleaseOfAnUnclearTag(t *testing.T) {
	s := newSetup(t)
	s.waitForApproval()
	s.releaseOnMain()
	s.gh.tags["v1.2.4"] = "abc"
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	err := deliver.Deliver(context.Background(), withClock(deps), followOpts)
	if err == nil || !strings.Contains(err.Error(), "no run of a workflow in .placet/delivery started for v1.2.3") || s.approvals() != 0 {
		t.Fatalf("got %v, approved %d", err, s.approvals())
	}
	if strings.Count(out.String(), "Skipping run 100: its release is of v1.2.3 or v1.2.4 (GitHub does not say which). To serve it: placet deliver --run 100") != 1 {
		t.Fatalf("%s", out.String())
	}
}

// A release of another tag of the same commit is not the tag's run.
func TestFollowLeavesTheReleaseOfAnotherTag(t *testing.T) {
	s := newSetup(t)
	s.waitForApproval()
	s.gh.setRun(100, func(r *github.Run) { r.Event, r.HeadBranch = "release", "v1.2.4" })
	s.gh.tags["v1.2.4"] = "abc"
	err := deliver.Deliver(context.Background(), withClock(s.deps(t)), followOpts)
	if err == nil || !strings.Contains(err.Error(), "started for v1.2.3") || s.approvals() != 0 {
		t.Fatalf("got %v, approved %d", err, s.approvals())
	}
}

// --run approves the Environment of an unclear release only if the profiles
// allow every tag it may be.
func TestDeliverRunOfAnUnclearTag(t *testing.T) {
	o := opts
	o.RunID = 100
	t.Run("all allowed", func(t *testing.T) {
		s := newSetup(t)
		s.waitForApproval()
		s.releaseOnMain()
		s.gh.tags["v1.2.4"] = "abc"
		go s.serveAfterApproval(t)
		if err := deliver.Deliver(context.Background(), s.deps(t), o); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("one not allowed", func(t *testing.T) {
		s := newSetup(t)
		s.waitForApproval()
		s.releaseOnMain()
		s.gh.tags["nightly"] = "abc"
		deps := s.deps(t)
		out := &syncWriter{w: &bytes.Buffer{}}
		deps.Out = out
		deps.Confirm = func(q string) (bool, error) { t.Errorf("asked %q", q); return false, nil }
		err := deliver.Deliver(context.Background(), withClock(deps), o)
		if err == nil || s.approvals() != 0 || !strings.Contains(out.String(), "Not approving environment release: no profile in .placet/delivery allows .github/workflows/release.yml on nightly or v1.2.3 (GitHub does not say which)") {
			t.Fatalf("got %v, approved %d\n%s", err, s.approvals(), out.String())
		}
	})
	t.Run("no tag allowed", func(t *testing.T) {
		s := newSetup(t)
		s.waitForApproval()
		s.releaseOnMain()
		s.gh.tags = map[string]string{"nightly": "abc"}
		err := deliver.Deliver(context.Background(), s.deps(t), o)
		if err == nil || !strings.Contains(err.Error(), "allows .github/workflows/release.yml on nightly") || s.approvals() != 0 {
			t.Fatalf("got %v", err)
		}
	})
}
