package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/github"
)

// fakeSettings is a repository without any settings, seen by an admin or not.
type fakeSettings struct{ admin bool }

func (f fakeSettings) RepoInfo(github.Repo) (*github.RepoInfo, error) {
	return &github.RepoInfo{DefaultBranch: "main", Admin: f.admin}, nil
}
func (f fakeSettings) Rulesets(github.Repo) ([]github.Ruleset, error) { return nil, nil }
func (f fakeSettings) Environment(_ github.Repo, name string) (*github.Environment, error) {
	return &github.Environment{Name: name, Limited: true, Refs: []string{"refs/tags/v*"}}, nil
}
func (f fakeSettings) BranchProtection(github.Repo, string) (*github.BranchProtection, error) {
	return &github.BranchProtection{}, nil
}
func (f fakeSettings) DefaultTokenPermission(github.Repo) (string, error) {
	if !f.admin {
		return "", errors.New("HTTP 403")
	}
	return "read", nil
}
func (f fakeSettings) ImmutableReleases(github.Repo) (bool, error) { return true, nil }
func (f fakeSettings) Files(github.Repo, string) ([]string, error) {
	return []string{".github/workflows/release.yml"}, nil
}
func (f fakeSettings) FileAt(github.Repo, string) ([]byte, error) { return nil, github.ErrNotFound }

func TestSettings(t *testing.T) {
	u := newUser(t, "alice", t.TempDir())
	if err := os.MkdirAll(filepath.Join(u.repo, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := u.run("", "settings", "check"); err == nil || !strings.Contains(err.Error(), "for example:\n\nformat: 1") {
		t.Fatalf("without profiles: %v", err)
	}
	write := func(more string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(u.repo, ConfigDir, "delivery"), []byte(deliveryTemplate+more), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("")
	u.gh.files = map[string]string{".github/workflows/release.yml": "on: push\npermissions: {}\njobs: {sign: {environment: release}}\n"}
	contains := func(out string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("lacks %q:\n%s", w, out)
			}
		}
	}

	u.gh.GitHub = fakeSettings{admin: true}
	out, err := u.run("", "settings", "check")
	if err == nil || err.Error() != "2 problem(s) in the settings of o/r; placet settings plan shows what to change" {
		t.Fatalf("got %v\n%s", err, out)
	}
	contains(out, "Settings of o/r\n", "  ok       environment release: limited to tags v*\n", "  error    tags v*: they can be moved or deleted\n", "  advice   no CODEOWNERS entry")

	out = u.mustRun("", "settings", "plan", "--repo", "x/y")
	contains(out, "Plan for the settings of x/y (nothing was changed)", "  + tag ruleset for tags v*\n      now:  not only admins can create them\n      new:  only admins create them\n",
		"      note: a wrong tag can then only be removed", "Stays as it is:\n  = environment release", "2 to create or tighten, 0 unknown, 0 to do by hand.")

	// What cannot be read is a problem for check, and unknown in the plan.
	u.gh.GitHub = fakeSettings{}
	out, err = u.run("", "settings", "check")
	if err == nil || !strings.Contains(err.Error(), "3 problem(s) in the settings of o/r, 1 of them could not be read") {
		t.Fatalf("got %v", err)
	}
	contains(out, "error    the default permission of GITHUB_TOKEN: could not read it: HTTP 403 (you are not an admin of o/r; an admin has to run this)")
	contains(u.mustRun("", "settings", "plan"), "Unknown, could not be read:\n  ? the default permission of GITHUB_TOKEN", "1 unknown")

	// Advice alone does not fail the check.
	u.gh.GitHub = fakeSettings{admin: true}
	write("protected-ref: false\n")
	if out, err := u.run("", "settings", "check"); err == nil {
		t.Fatalf("protected-ref set twice is accepted:\n%s", out)
	}
	if err := os.WriteFile(filepath.Join(u.repo, ConfigDir, "delivery"), []byte(strings.Replace(deliveryTemplate, "protected-ref: true", "protected-ref: false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	contains(u.mustRun("", "settings", "check"), "The settings are fine, with 4 line(s) of advice.")
}
