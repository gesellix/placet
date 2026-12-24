package deliver_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/github"
)

// Environments without a profile are looked at side by side while a tag is
// followed; each is named once.
func TestFollowNotesEnvironmentsWithoutAProfile(t *testing.T) {
	const n = 20
	s := newSetup(t)
	for i := range n {
		s.gh.pending = append(s.gh.pending, github.PendingDeployment{EnvironmentID: int64(i + 1), EnvironmentName: fmt.Sprintf("other-%02d", i), CanApprove: true})
	}
	s.gh.setRun(100, func(r *github.Run) { r.Status = "waiting" })
	deps := s.deps(t)
	out := &syncWriter{w: &bytes.Buffer{}}
	deps.Out = out
	go func() {
		for strings.Count(out.String(), "Not approving environment") < n {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // a few more rounds
		s.endRun(100)
	}()
	err := deliver.Deliver(context.Background(), deps, followOpts)
	if err == nil || !strings.Contains(err.Error(), "ended without asking for secrets") || s.approvals() != 0 {
		t.Fatalf("got %v, approved %d", err, s.approvals())
	}
	if got := strings.Count(out.String(), "Not approving environment"); got != n {
		t.Fatalf("%d notes, want %d", got, n)
	}
}
