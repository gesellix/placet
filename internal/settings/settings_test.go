package settings

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/profiles"
)

type fakeGitHub struct {
	info       github.RepoInfo
	rulesets   []github.Ruleset
	envs       map[string]*github.Environment
	protection *github.BranchProtection
	token      string
	immutable  bool
	files      map[string]string
	fail       map[string]error // by method
}

func (f *fakeGitHub) RepoInfo(github.Repo) (*github.RepoInfo, error) {
	return &f.info, f.fail["RepoInfo"]
}

func (f *fakeGitHub) Rulesets(github.Repo) ([]github.Ruleset, error) {
	if err := f.fail["Rulesets"]; err != nil {
		return nil, err
	}
	return f.rulesets, nil
}

func (f *fakeGitHub) Environment(_ github.Repo, name string) (*github.Environment, error) {
	if err := f.fail["Environment"]; err != nil {
		return nil, err
	}
	if f.envs[name] == nil {
		return nil, github.ErrNotFound
	}
	return f.envs[name], nil
}

func (f *fakeGitHub) BranchProtection(github.Repo, string) (*github.BranchProtection, error) {
	if err := f.fail["BranchProtection"]; err != nil {
		return nil, err
	}
	if f.protection == nil {
		return nil, github.ErrNotFound
	}
	return f.protection, nil
}

func (f *fakeGitHub) DefaultTokenPermission(github.Repo) (string, error) {
	return f.token, f.fail["DefaultTokenPermission"]
}

func (f *fakeGitHub) ImmutableReleases(github.Repo) (bool, error) {
	return f.immutable, f.fail["ImmutableReleases"]
}

func (f *fakeGitHub) Files(_ github.Repo, dir string) ([]string, error) {
	var out []string
	for p := range f.files {
		if strings.HasPrefix(p, dir+"/") {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, f.fail["Files"]
}

func (f *fakeGitHub) FileAt(_ github.Repo, path string) ([]byte, error) {
	if err := f.fail["FileAt "+path]; err != nil {
		return nil, err
	}
	if s, ok := f.files[path]; ok {
		return []byte(s), nil
	}
	return nil, github.ErrNotFound
}

var (
	admins = []github.BypassActor{{ID: 5, Type: "RepositoryRole", Mode: "always"}}
	nobody = []github.BypassActor{}
)

func ruleset(target, include string, bypass []github.BypassActor, rules ...string) github.Ruleset {
	r := github.Ruleset{Name: "some name", Target: target, Enforcement: "active", BypassActors: bypass}
	r.Conditions.RefName.Include = []string{include}
	for _, t := range rules {
		r.Rules = append(r.Rules, github.Rule{Type: t})
	}
	return r
}

const releaseYML = `on:
  push:
    tags: [v*]
permissions: {}
jobs:
  sign:
    environment: release
    permissions:
      id-token: write
`

const profile = `format: 1

[release]
workflow:    .github/workflows/release.yml
job:         sign
environment: release
ref:         refs/tags/v*
secrets:     key
`

// safe is a repository with everything as placet needs it.
func safe() *fakeGitHub {
	reviews := ruleset("branch", "~DEFAULT_BRANCH", admins, "pull_request")
	reviews.Rules[0].Parameters.RequireCodeOwnerReview = true
	return &fakeGitHub{
		info: github.RepoInfo{DefaultBranch: "main", Admin: true},
		rulesets: []github.Ruleset{
			ruleset("tag", "refs/tags/v*", admins, "creation"),
			ruleset("tag", "refs/tags/v*", nobody, "update", "deletion"),
			ruleset("branch", "~DEFAULT_BRANCH", admins, "deletion", "non_fast_forward"),
			reviews,
		},
		envs:      map[string]*github.Environment{"release": {Name: "release", RequiredReviewers: true, Limited: true, Refs: []string{"refs/tags/v*"}}},
		token:     "read",
		immutable: true,
		files:     map[string]string{".github/workflows/release.yml": releaseYML, ".github/CODEOWNERS": "* @o\n"},
		fail:      map[string]error{},
	}
}

func check(t *testing.T, gh GitHub, delivery string) []Finding {
	t.Helper()
	set, err := profiles.Parse(strings.NewReader(delivery))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Check(gh, github.Repo{Owner: "o", Name: "r"}, set)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func (l Level) name() string { return [...]string{"ok", "problem", "unread", "advice"}[l] }

// notOK lists the findings that are not OK as "level: text"; "+" marks one
// with a planned change.
func notOK(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		if f.Level == OK {
			continue
		}
		mark := ""
		if f.Change != nil {
			mark = "+"
		}
		out = append(out, mark+f.Level.name()+": "+f.Text)
	}
	return out
}

func TestSafeRepository(t *testing.T) {
	if got := notOK(check(t, safe(), profile)); len(got) != 0 {
		t.Fatalf("%s", strings.Join(got, "\n"))
	}
}

func TestEmptyRepository(t *testing.T) {
	gh := safe()
	gh.rulesets, gh.envs, gh.token, gh.immutable = nil, nil, "write", false
	gh.files = map[string]string{".github/workflows/release.yml": releaseYML, ".github/workflows/ci.yml": "on: push\njobs:\n  test: {}\n"}
	findings := check(t, gh, profile)
	want := []string{
		"+problem: environment release does not exist",
		"+problem: tags v*: not only admins can create them",
		"+problem: tags v*: they can be moved or deleted",
		"+problem: branch main: it can be deleted or force-pushed",
		"+problem: the default permission of GITHUB_TOKEN is write",
		"advice: no CODEOWNERS entry covers .placet/",
		"advice: published releases can be changed",
	}
	got := notOK(findings)
	if len(got) != len(want) {
		t.Fatalf("%s", strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("got %q, want %q", got[i], want[i])
		}
	}
	for _, f := range findings {
		if f.Change != nil && strings.Contains(f.Change.New, "nobody moves") && !strings.Contains(f.Change.Note, "switching this ruleset off") {
			t.Error("the plan does not warn that a wrong tag stays")
		}
		if strings.Contains(f.Text, "GITHUB_TOKEN") && !strings.HasSuffix(f.Change.Note, ": ci.yml") {
			t.Errorf("note: %q", f.Change.Note)
		}
	}
}

// Each case changes one thing about a safe repository.
func TestOneSetting(t *testing.T) {
	forbidden := errors.New("HTTP 403")
	tag := func(i int, change func(r *github.Ruleset)) func(*fakeGitHub) {
		return func(gh *fakeGitHub) { change(&gh.rulesets[i]) }
	}
	for name, tc := range map[string]struct {
		change  func(gh *fakeGitHub)
		profile string
		want    []string // prefixes, in order
	}{
		"environment without a limit": {func(gh *fakeGitHub) { gh.envs["release"].Limited, gh.envs["release"].Refs = false, nil }, "", []string{"+problem: environment release is not limited"}},
		"environment without a limit or admin bypass": {func(gh *fakeGitHub) {
			gh.envs["release"].Limited, gh.envs["release"].NoAdminBypass = false, true
		}, "", []string{"problem: environment release is not limited"}},
		"environment lacks the ref":  {func(gh *fakeGitHub) { gh.envs["release"].Refs = []string{"refs/heads/main"} }, "", []string{"problem: environment release does not allow tags v*", "advice: environment release also allows branch main"}},
		"environment allows any tag": {func(gh *fakeGitHub) { gh.envs["release"].Refs = []string{"refs/tags/*"} }, "", []string{"problem: environment release allows tags *, more than"}},
		"environment for protected branches": {func(gh *fakeGitHub) {
			gh.envs["release"].ProtectedBranchesOnly, gh.envs["release"].Refs = true, nil
		}, "", []string{"problem: environment release allows only protected branches"}},
		"environment without reviewers": {func(gh *fakeGitHub) { gh.envs["release"].RequiredReviewers = false }, "", []string{"advice: environment release has no required reviewers"}},
		"environment unreadable":        {func(gh *fakeGitHub) { gh.fail["Environment"] = forbidden }, "", []string{"unread: environment release: could not read it: HTTP 403"}},

		"ruleset switched off":           {tag(0, func(r *github.Ruleset) { r.Enforcement = "disabled" }), "", []string{"+problem: tags v*: not only admins"}},
		"ruleset only evaluated":         {tag(1, func(r *github.Ruleset) { r.Enforcement = "evaluate" }), "", []string{"+problem: tags v*: they can be moved"}},
		"ruleset for branches":           {tag(1, func(r *github.Ruleset) { r.Target = "branch" }), "", []string{"+problem: tags v*: they can be moved"}},
		"ruleset for all tags":           {tag(1, func(r *github.Ruleset) { r.Conditions.RefName.Include = []string{"~ALL"} }), "", nil},
		"ruleset for more tags":          {tag(1, func(r *github.Ruleset) { r.Conditions.RefName.Include = []string{"refs/tags/*"} }), "", nil},
		"ruleset for fewer tags":         {tag(1, func(r *github.Ruleset) { r.Conditions.RefName.Include = []string{"refs/tags/v1*"} }), "", []string{"+problem: tags v*: they can be moved"}},
		"ruleset with an exception":      {tag(1, func(r *github.Ruleset) { r.Conditions.RefName.Exclude = []string{"refs/tags/v0*"} }), "", []string{"+problem: tags v*: they can be moved"}},
		"ruleset with another exception": {tag(1, func(r *github.Ruleset) { r.Conditions.RefName.Exclude = []string{"refs/tags/nightly*"} }), "", nil},
		"no deletion rule":               {tag(1, func(r *github.Ruleset) { r.Rules = r.Rules[:1] }), "", []string{"+problem: tags v*: they can be moved"}},
		"admins may move tags":           {tag(1, func(r *github.Ruleset) { r.BypassActors = admins }), "", []string{"+problem: tags v*: they can be moved"}},
		"writers may create tags": {tag(0, func(r *github.Ruleset) {
			r.BypassActors = append([]github.BypassActor{{ID: 4, Type: "RepositoryRole"}}, admins...)
		}), "", []string{"+problem: tags v*: not only admins"}},
		"an app may create tags": {tag(0, func(r *github.Ruleset) {
			r.BypassActors = append([]github.BypassActor{{ID: 77, Type: "Integration"}}, admins...)
		}), "", []string{"advice: tags v*: besides admins, Integration 77"}},
		"nobody creates tags": {tag(0, func(r *github.Ruleset) { r.BypassActors = nobody }), "", nil},
		"bypass lists hidden": {func(gh *fakeGitHub) {
			gh.info.Admin = false
			for i := range gh.rulesets {
				gh.rulesets[i].BypassActors = nil
			}
		}, "", []string{"unread: tags v*: who may create them: could not read it", "unread: tags v*: who may move or delete them: could not read it"}},
		"rulesets unreadable": {func(gh *fakeGitHub) { gh.fail["Rulesets"] = forbidden }, "", []string{"unread: tag rulesets", "unread: branch rulesets", "advice: required code owner reviews: could not read it"}},

		"classic branch protection": {func(gh *fakeGitHub) {
			gh.rulesets = gh.rulesets[:2]
			gh.protection = &github.BranchProtection{CodeOwnerReviews: true}
		}, "", nil},
		"classic protection with force push": {func(gh *fakeGitHub) {
			gh.rulesets = append(gh.rulesets[:2], gh.rulesets[3])
			gh.protection = &github.BranchProtection{AllowsForcePush: true}
		}, "", []string{"+problem: branch main: it can be deleted or force-pushed"}},
		"classic protection unreadable": {func(gh *fakeGitHub) {
			gh.rulesets = append(gh.rulesets[:2], gh.rulesets[3])
			gh.fail["BranchProtection"] = forbidden
		}, "", []string{"unread: branch main: no ruleset protects it"}},

		"another branch in a profile": {func(gh *fakeGitHub) { gh.envs["release"].Refs = []string{"refs/tags/v*", "refs/heads/hotfix"} },
			strings.Replace(profile, "refs/tags/v*", "refs/tags/v* refs/heads/hotfix", 1), []string{"+problem: branch hotfix: it can be"}},
		"unprotected refs allowed": {func(gh *fakeGitHub) { gh.rulesets = gh.rulesets[2:] }, profile + "protected-ref: false\n",
			[]string{"advice: tags v*: anyone with write access can create them", "advice: tags v*: they can be moved"}},

		"token write": {func(gh *fakeGitHub) { gh.token = "write" }, "", []string{"+problem: the default permission of GITHUB_TOKEN is write"}},
		"token unreadable": {func(gh *fakeGitHub) { gh.fail["DefaultTokenPermission"] = forbidden; gh.info.Admin = false }, "",
			[]string{"unread: the default permission of GITHUB_TOKEN: could not read it: HTTP 403 (you are not an admin of o/r; an admin has to run this)"}},
		"workflow without permissions": {func(gh *fakeGitHub) { gh.files[".github/workflows/ci.yml"] = "on: push\njobs:\n  test: {}\n" }, "",
			[]string{"advice: workflows that rely on the default permission of GITHUB_TOKEN: ci.yml"}},
		"pull request": {func(gh *fakeGitHub) {
			gh.files[".github/workflows/release.yml"] = strings.Replace(releaseYML, "on:\n", "on:\n  pull_request_target:\n", 1)
		}, "", []string{"problem: workflow .github/workflows/release.yml is also started by pull_request_target"}},
		"workflow missing": {func(gh *fakeGitHub) { delete(gh.files, ".github/workflows/release.yml") }, "",
			[]string{"problem: workflow .github/workflows/release.yml does not exist"}},
		"workflow broken":      {func(gh *fakeGitHub) { gh.files[".github/workflows/x.yml"] = "jobs: [" }, "", []string{"problem: workflow .github/workflows/x.yml does not parse"}},
		"workflow unreadable":  {func(gh *fakeGitHub) { gh.fail["FileAt .github/workflows/release.yml"] = forbidden }, "", []string{"unread: workflow .github/workflows/release.yml"}},
		"workflows unreadable": {func(gh *fakeGitHub) { gh.fail["Files"] = forbidden }, "", []string{"unread: the workflows in .github/workflows"}},
		"another job with id-token": {func(gh *fakeGitHub) {
			gh.files[".github/workflows/release.yml"] = releaseYML + "  publish:\n    environment: {name: release}\n    permissions: {id-token: write}\n"
		}, "", []string{"advice: job publish in .github/workflows/release.yml has id-token: write"}},

		"owner removed again":     {func(gh *fakeGitHub) { gh.files[".github/CODEOWNERS"] = "* @o\n/.placet/ # nobody\n" }, "", []string{"advice: no CODEOWNERS entry"}},
		"reviews not required":    {func(gh *fakeGitHub) { gh.rulesets = gh.rulesets[:3] }, "", []string{"advice: CODEOWNERS covers .placet/, but"}},
		"releases can change":     {func(gh *fakeGitHub) { gh.immutable = false }, "", []string{"advice: published releases can be changed"}},
		"immutability unreadable": {func(gh *fakeGitHub) { gh.fail["ImmutableReleases"] = forbidden }, "", []string{"advice: immutable releases: could not read it"}},
	} {
		t.Run(name, func(t *testing.T) {
			gh := safe()
			tc.change(gh)
			p := tc.profile
			if p == "" {
				p = profile
			}
			got := notOK(check(t, gh, p))
			fits := len(got) == len(tc.want)
			for i := 0; fits && i < len(got); i++ {
				fits = strings.HasPrefix(got[i], tc.want[i])
			}
			if !fits {
				t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tc.want, "\n  "))
			}
		})
	}
}

func TestRepositoryUnreadable(t *testing.T) {
	gh := safe()
	gh.fail["RepoInfo"] = errors.New("HTTP 404")
	set, _ := profiles.Parse(strings.NewReader(profile))
	if _, err := Check(gh, github.Repo{Owner: "o", Name: "r"}, set); err == nil || !strings.Contains(err.Error(), "read the repository o/r: HTTP 404") {
		t.Fatalf("got %v", err)
	}
}

func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		outer, inner string
		want         bool
	}{
		{"refs/tags/v*", "refs/tags/v*", true},
		{"refs/tags/*", "refs/tags/v*", true},
		{"refs/tags/v*", "refs/tags/v1.?", true},
		{"refs/tags/v*", "refs/tags/*", false},
		{"refs/tags/v?", "refs/tags/v*", false},   // v* also fits v12
		{"refs/tags/[v]*", "refs/tags/v*", false}, // not understood: not claimed
		{"refs/heads/*", "refs/heads/release/*", false},
		{"refs/heads/main", "refs/heads/main", true},
		{"refs/heads/main", "refs/heads/m*", false},
	} {
		if got := covers(tc.outer, tc.inner); got != tc.want {
			t.Errorf("covers(%q, %q) = %v", tc.outer, tc.inner, got)
		}
	}
	if !disjoint("refs/heads/main", "refs/heads/main2") || disjoint("refs/heads/m*", "refs/heads/main") || disjoint("refs/heads/main", "refs/heads/main") {
		t.Error("disjoint")
	}
}

// written records what Apply sends.
type written struct {
	envs     []github.Environment
	rulesets []github.NewRuleset
	token    string
}

func (w *written) LimitEnvironment(_ github.Repo, env *github.Environment) error {
	w.envs = append(w.envs, *env)
	return nil
}

func (w *written) CreateRuleset(_ github.Repo, r github.NewRuleset) error {
	w.rulesets = append(w.rulesets, r)
	return nil
}

func (w *written) SetDefaultTokenPermission(_ github.Repo, permission string) error {
	w.token = permission
	return nil
}

func TestApply(t *testing.T) {
	reviewers := []github.Reviewer{{Type: "User", ID: 7}}
	gh := safe()
	// A switched-off ruleset keeps its name.
	off := ruleset("tag", "refs/tags/v*", nobody, "update", "deletion")
	off.Name, off.Enforcement = "release tags: keep", "disabled"
	gh.rulesets, gh.token = []github.Ruleset{off}, "write"
	gh.envs = map[string]*github.Environment{"release": {Name: "release", RequiredReviewers: true, Reviewers: reviewers, WaitTimer: 5}}
	w := &written{}
	for _, f := range check(t, gh, strings.Replace(profile, "refs/tags/v*", "refs/tags/v* refs/heads/hotfix", 1)) {
		if f.Change != nil {
			if err := f.Change.Apply(w, github.Repo{Owner: "o", Name: "r"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := &written{
		// The reviewers and the timer stay.
		envs: []github.Environment{{Name: "release", RequiredReviewers: true, Reviewers: reviewers, WaitTimer: 5, Refs: []string{"refs/tags/v*", "refs/heads/hotfix"}}},
		rulesets: []github.NewRuleset{
			{Name: "release tags: create", Target: "tag", Include: []string{"refs/tags/v*"}, Rules: []string{"creation"}, BypassActors: admins},
			{Name: "release tags: keep (2)", Target: "tag", Include: []string{"refs/tags/v*"}, Rules: []string{"update", "deletion"}},
			{Name: "protect branch main", Target: "branch", Include: []string{"~DEFAULT_BRANCH"}, Rules: []string{"deletion", "non_fast_forward"}},
			{Name: "protect branch hotfix", Target: "branch", Include: []string{"refs/heads/hotfix"}, Rules: []string{"deletion", "non_fast_forward"}},
		},
		token: "read",
	}
	if !reflect.DeepEqual(w, want) {
		t.Errorf("got  %+v\nwant %+v", w, want)
	}
	if gh.envs["release"].Refs != nil {
		t.Error("planning changed what was read")
	}
	if err := (&Change{What: "x"}).Apply(w, github.Repo{}); err == nil {
		t.Error("an empty change is accepted")
	}
}
