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

func (f fakeSettings) LimitEnvironment(github.Repo, *github.Environment) error {
	return errors.New("unexpected")
}
func (f fakeSettings) CreateRuleset(github.Repo, github.NewRuleset) error {
	return errors.New("unexpected")
}
func (f fakeSettings) SetDefaultTokenPermission(github.Repo, string) error {
	return errors.New("unexpected")
}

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

	u.gh.settingsGitHub = fakeSettings{admin: true}
	out, err := u.run("", "settings", "check")
	if err == nil || err.Error() != "2 problem(s) in the settings of o/r; placet settings plan shows what to change" {
		t.Fatalf("got %v\n%s", err, out)
	}
	contains(out, "Settings of o/r\n", "  ok       environment release: limited to tags v*\n", "  error    tags v*: they can be moved or deleted\n", "  advice   no CODEOWNERS entry")

	out = u.mustRun("", "settings", "plan", "--repo", "x/y")
	contains(out, "Plan for the settings of x/y\n", "\nNothing was changed; placet settings apply", "  + tag ruleset for tags v*\n      now:  not only admins can create them\n      new:  only admins create them\n",
		"      note: a wrong tag can then only be removed", "Stays as it is:\n  = environment release", "2 to create or tighten, 0 unknown, 0 to do by hand.")

	// What cannot be read is a problem for check, and unknown in the plan.
	u.gh.settingsGitHub = fakeSettings{}
	out, err = u.run("", "settings", "check")
	if err == nil || !strings.Contains(err.Error(), "3 problem(s) in the settings of o/r, 1 of them could not be read") {
		t.Fatalf("got %v", err)
	}
	contains(out, "error    the default permission of GITHUB_TOKEN: could not read it: HTTP 403 (you are not an admin of o/r; an admin has to run this)")
	contains(u.mustRun("", "settings", "plan"), "Unknown, could not be read:\n  ? the default permission of GITHUB_TOKEN", "1 unknown")

	// Advice alone does not fail the check.
	u.gh.settingsGitHub = fakeSettings{admin: true}
	write("protected-ref: false\n")
	if out, err := u.run("", "settings", "check"); err == nil {
		t.Fatalf("protected-ref set twice is accepted:\n%s", out)
	}
	if err := os.WriteFile(filepath.Join(u.repo, ConfigDir, "delivery"), []byte(strings.Replace(deliveryTemplate, "protected-ref: true", "protected-ref: false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	contains(u.mustRun("", "settings", "check"), "The settings are fine, with 4 line(s) of advice.")
}

// liveSettings keeps the rulesets that are created.
type liveSettings struct {
	fakeSettings
	rulesets []github.Ruleset
	token    string
	reads    int
	onRead   func(n int) // before the nth read
	fail     string      // the name of a ruleset that cannot be created
}

func (f *liveSettings) RepoInfo(r github.Repo) (*github.RepoInfo, error) {
	f.reads++
	if f.onRead != nil {
		f.onRead(f.reads)
	}
	return f.fakeSettings.RepoInfo(r)
}
func (f *liveSettings) Rulesets(github.Repo) ([]github.Ruleset, error) { return f.rulesets, nil }
func (f *liveSettings) BranchProtection(github.Repo, string) (*github.BranchProtection, error) {
	return nil, github.ErrNotFound
}
func (f *liveSettings) DefaultTokenPermission(github.Repo) (string, error) { return f.token, nil }
func (f *liveSettings) SetDefaultTokenPermission(_ github.Repo, p string) error {
	f.token = p
	return nil
}
func (f *liveSettings) CreateRuleset(_ github.Repo, n github.NewRuleset) error {
	if n.Name == f.fail {
		return errors.New("HTTP 422")
	}
	r := github.Ruleset{Name: n.Name, Target: n.Target, Enforcement: "active", BypassActors: append([]github.BypassActor{}, n.BypassActors...)}
	r.Conditions.RefName.Include = n.Include
	for _, t := range n.Rules {
		r.Rules = append(r.Rules, github.Rule{Type: t})
	}
	f.rulesets = append(f.rulesets, r)
	return nil
}

func TestSettingsApply(t *testing.T) {
	u := newUser(t, "alice", t.TempDir())
	if err := os.MkdirAll(filepath.Join(u.repo, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(u.repo, ConfigDir, "delivery"), []byte(deliveryTemplate), 0o600); err != nil {
		t.Fatal(err)
	}
	u.gh.files = map[string]string{".github/workflows/release.yml": "on: push\npermissions: {}\njobs: {sign: {environment: release}}\n"}
	fresh := func() *liveSettings {
		live := &liveSettings{fakeSettings: fakeSettings{admin: true}, token: "write"}
		u.gh.settingsGitHub = live
		return live
	}
	fails := func(want string, args ...string) string {
		t.Helper()
		out, err := u.run("", append([]string{"settings", "apply"}, args...)...)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q\n%s", err, want, out)
		}
		return out
	}

	live := fresh()
	out := u.mustRun("", "settings", "apply", "--yes")
	for _, w := range []string{"4 to create or tighten", "  done  tag ruleset for tags v*\n", "  done  default permission of GITHUB_TOKEN\n", "The settings are fine"} {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q:\n%s", w, out)
		}
	}
	if len(live.rulesets) != 3 || live.token != "read" {
		t.Fatalf("%+v", live)
	}
	// A second time, there is nothing to do and nothing to ask.
	if out := u.mustRun("", "settings", "apply"); !strings.Contains(out, "0 to create or tighten") || strings.Contains(out, "done") || len(live.rulesets) != 3 {
		t.Errorf("%s", out)
	}

	// Someone changes a setting between the plan and the changes.
	live = fresh()
	live.onRead = func(n int) {
		if n == 2 {
			live.token = "read"
		}
	}
	fails("changed since the plan was made; nothing was changed", "--yes")
	if len(live.rulesets) != 0 {
		t.Error("changed anyway")
	}

	// One change fails: the ones before it stay.
	live = fresh()
	live.fail = "release tags: keep"
	fails("tag ruleset for tags v*: HTTP 422 (1 of 4 changes were made before it", "--yes")

	// Unreadable: it stops before asking.
	u.gh.settingsGitHub = fakeSettings{}
	if out := fails("1 required setting(s) of o/r could not be read; nothing was changed"); !strings.Contains(out, "Unknown, could not be read") {
		t.Errorf("%s", out)
	}
}
