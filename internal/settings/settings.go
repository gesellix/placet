// Package settings compares the repository settings placet relies on with
// what the delivery profiles need. Check only reads: "placet settings check"
// and "placet settings plan" show its findings in two ways. Apply makes one
// of the changes it found, for "placet settings apply".
package settings

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/workflows"
)

// GitHub is the part of the GitHub API the package reads.
type GitHub interface {
	RepoInfo(repo github.Repo) (*github.RepoInfo, error)
	Rulesets(repo github.Repo) ([]github.Ruleset, error)
	Environment(repo github.Repo, name string) (*github.Environment, error)
	BranchProtection(repo github.Repo, branch string) (*github.BranchProtection, error)
	DefaultTokenPermission(repo github.Repo) (string, error)
	ImmutableReleases(repo github.Repo) (bool, error)
	Files(repo github.Repo, dir string) ([]string, error)
	FileAt(repo github.Repo, path string) ([]byte, error)
}

// Level says what a finding means.
type Level int

const (
	// OK means the setting is as placet needs it.
	OK Level = iota
	// Problem means that a required setting is missing or too loose.
	Problem
	// Unread means that a required setting could not be read. It counts like a
	// problem, so that nobody takes an unchecked repository as safe.
	Unread
	// Advice is worth changing or knowing, but not required.
	Advice
)

// Finding is the state of one setting.
type Finding struct {
	Level Level
	Text  string
	// Change is what would fix it; nil if placet leaves that to you, and
	// ByHand says what to do.
	Change *Change
	ByHand string
}

// Change is one setting to create or tighten.
type Change struct {
	What     string // "environment release"
	Now, New string
	Note     string // what to know before making it

	// What to send; exactly one is set.
	environment *github.Environment
	ruleset     *github.NewRuleset
	token       string
}

// Writer is the part of the GitHub API that changes settings.
type Writer interface {
	LimitEnvironment(repo github.Repo, env *github.Environment) error
	CreateRuleset(repo github.Repo, r github.NewRuleset) error
	SetDefaultTokenPermission(repo github.Repo, permission string) error
}

// Apply makes the change.
func (c *Change) Apply(gh Writer, repo github.Repo) error {
	switch {
	case c.environment != nil:
		return gh.LimitEnvironment(repo, c.environment)
	case c.ruleset != nil:
		return gh.CreateRuleset(repo, *c.ruleset)
	case c.token != "":
		return gh.SetDefaultTokenPermission(repo, c.token)
	}
	return fmt.Errorf("%s: nothing to send", c.What)
}

// adminRole is the ID of the admin role in a ruleset's bypass list.
const adminRole = 5

type checker struct {
	gh       GitHub
	repo     github.Repo
	info     *github.RepoInfo
	set      *profiles.Set
	findings []Finding

	rulesets    []github.Ruleset
	rulesetsErr error
	names       []string // of the rulesets, also of planned ones
	files       map[string]*workflows.File
}

// Check reads the settings and compares them with the profiles. An error
// means that the repository itself could not be read.
func Check(gh GitHub, repo github.Repo, set *profiles.Set) ([]Finding, error) {
	info, err := gh.RepoInfo(repo)
	if err != nil {
		return nil, fmt.Errorf("read the repository %s: %w", repo, err)
	}
	c := &checker{gh: gh, repo: repo, info: info, set: set, files: map[string]*workflows.File{}}
	c.rulesets, c.rulesetsErr = gh.Rulesets(repo)
	for _, r := range c.rulesets {
		c.names = append(c.names, r.Name)
	}
	c.environments()
	c.tags()
	c.branches()
	c.workflows()
	c.codeOwners()
	c.releases()
	return c.findings, nil
}

func (c *checker) add(f Finding) { c.findings = append(c.findings, f) }

func (c *checker) ok(format string, args ...any) {
	c.add(Finding{Level: OK, Text: fmt.Sprintf(format, args...)})
}

func (c *checker) advise(byHand, format string, args ...any) {
	c.add(Finding{Level: Advice, Text: fmt.Sprintf(format, args...), ByHand: byHand})
}

// unread notes a setting that could not be read.
func (c *checker) unread(level Level, what string, err error) {
	c.add(Finding{Level: level, Text: fmt.Sprintf("%s: could not read it: %v%s", what, err, c.adminHint())})
}

// newRuleset plans a ruleset under a name that is still free: GitHub refuses
// a second one of the same name, and a switched-off one keeps its name.
func (c *checker) newRuleset(name, target string, include []string, bypass []github.BypassActor, rules ...string) *github.NewRuleset {
	free := name
	for i := 2; slices.Contains(c.names, free); i++ {
		free = fmt.Sprintf("%s (%d)", name, i)
	}
	c.names = append(c.names, free)
	return &github.NewRuleset{Name: free, Target: target, Include: include, Rules: rules, BypassActors: bypass}
}

func (c *checker) adminHint() string {
	if c.info.Admin {
		return ""
	}
	return " (you are not an admin of " + c.repo.String() + "; an admin has to run this)"
}

// environments checks that each Environment exists and is limited to the
// refs of its profiles.
func (c *checker) environments() {
	var names []string
	refs := map[string][]string{}
	for _, p := range c.set.Profiles() {
		if !slices.Contains(names, p.Environment) {
			names = append(names, p.Environment)
		}
		for _, r := range p.Refs {
			if !slices.Contains(refs[p.Environment], r) {
				refs[p.Environment] = append(refs[p.Environment], r)
			}
		}
	}
	for _, name := range names {
		c.environment(name, refs[name])
	}
}

func (c *checker) environment(name string, want []string) {
	what := "environment " + name
	env, err := c.gh.Environment(c.repo, name)
	switch {
	case err != nil && !errors.Is(err, github.ErrNotFound):
		c.unread(Unread, what, err)
		return
	case err != nil:
		c.add(Finding{Level: Problem, Text: what + " does not exist",
			Change: &Change{What: what, Now: "does not exist", New: "deployments only from " + shownAll(want),
				environment: &github.Environment{Name: name, Refs: want}}})
		return
	case !env.Limited && env.NoAdminBypass:
		// Changing it could let admins skip its rules again.
		c.add(Finding{Level: Problem, Text: what + " is not limited to refs: any branch or tag can use it",
			ByHand: "limit it to " + shownAll(want) + " (placet leaves an Environment to you that admins cannot bypass)"})
	case !env.Limited:
		c.add(Finding{Level: Problem, Text: what + " is not limited to refs: any branch or tag can use it",
			Change: &Change{What: what, Now: "any branch or tag can deploy", New: "deployments only from " + shownAll(want),
				environment: limited(env, want)}})
	case env.ProtectedBranchesOnly:
		if slices.ContainsFunc(want, func(r string) bool { return strings.HasPrefix(r, "refs/tags/") }) {
			c.add(Finding{Level: Problem, Text: what + " allows only protected branches, but its profiles name " + shownAll(want),
				ByHand: "choose \"Selected branches and tags\" for it, and add " + shownAll(want)})
		} else {
			c.ok("%s: only protected branches", what)
		}
	default:
		c.environmentRefs(what, env.Refs, want)
	}
	if !env.RequiredReviewers {
		c.advise("add required reviewers to it, if your GitHub plan has them",
			"%s has no required reviewers: every run starts the job, which waits for a delivery", what)
	}
}

// limited is env as it is, but only for the refs.
func limited(env *github.Environment, refs []string) *github.Environment {
	e := *env
	e.Refs = refs
	return &e
}

func (c *checker) environmentRefs(what string, have, want []string) {
	// Adding a ref would loosen the limit, so that stays with you.
	var missing, extra []string
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h string) bool { return covers(h, w) }) {
			missing = append(missing, w)
		}
	}
	for _, h := range have {
		if !slices.ContainsFunc(want, func(w string) bool { return covers(w, h) }) {
			extra = append(extra, h)
		}
	}
	if len(missing) > 0 {
		c.add(Finding{Level: Problem, Text: fmt.Sprintf("%s does not allow %s, which its profiles name: such a job cannot start", what, shownAll(missing)),
			ByHand: "allow " + shownAll(missing) + " in it, or correct the profiles"})
	}
	open := slices.IndexFunc(extra, func(r string) bool { return r == "refs/heads/*" || r == "refs/tags/*" })
	switch {
	case open >= 0:
		c.add(Finding{Level: Problem, Text: fmt.Sprintf("%s allows %s, more than its profiles name (%s)", what, shownAll(extra), shownAll(want)),
			ByHand: "limit it to " + shownAll(want)})
	case len(extra) > 0:
		c.advise("remove them, unless another job needs them",
			"%s also allows %s, which none of its profiles names", what, shownAll(extra))
	}
	if len(missing) == 0 && open < 0 {
		c.ok("%s: limited to %s", what, shownAll(have))
	}
}

// wanted is a ref pattern to protect. A pattern that only profiles with
// "protected-ref: false" name is optional.
type wanted struct {
	ref      string
	required bool
}

func (c *checker) wantedRefs(prefix string) []wanted {
	var out []wanted
	for _, p := range c.set.Profiles() {
		for _, r := range p.Refs {
			if !strings.HasPrefix(r, prefix) {
				continue
			}
			i := slices.IndexFunc(out, func(w wanted) bool { return w.ref == r })
			if i < 0 {
				i = len(out)
				out = append(out, wanted{ref: r})
			}
			out[i].required = out[i].required || p.RequireProtectedRef
		}
	}
	return out
}

// rule returns the active rulesets that apply a rule to every ref of the
// pattern.
func (c *checker) rule(target, ref, ruleType string) []github.Ruleset {
	resolve := func(pattern string) string {
		switch pattern {
		case "~DEFAULT_BRANCH":
			return "refs/heads/" + c.info.DefaultBranch
		case "~ALL":
			return ref
		}
		return pattern
	}
	var out []github.Ruleset
	for _, rs := range c.rulesets {
		if rs.Enforcement != "active" || rs.Target != target ||
			!slices.ContainsFunc(rs.Rules, func(r github.Rule) bool { return r.Type == ruleType }) {
			continue
		}
		names := rs.Conditions.RefName
		if slices.ContainsFunc(names.Include, func(p string) bool { return covers(resolve(p), ref) }) &&
			!slices.ContainsFunc(names.Exclude, func(p string) bool { return !disjoint(resolve(p), ref) }) {
			out = append(out, rs)
		}
	}
	return out
}

// tags checks the tag rulesets.
func (c *checker) tags() {
	refs := c.wantedRefs("refs/tags/")
	if len(refs) == 0 {
		return
	}
	if c.rulesetsErr != nil {
		c.unread(Unread, "tag rulesets", c.rulesetsErr)
		return
	}
	var create, keep []string // to protect with a new ruleset
	for _, w := range refs {
		name := shown(w.ref)
		problem := func(text string) bool {
			if !w.required {
				c.advise("protect them with a ruleset", "%s: %s (protected-ref: false allows that)", name, text)
				return false
			}
			return true
		}
		switch state, who := c.tagCreation(w.ref); state {
		case OK:
			c.ok("%s: only admins create them", name)
		case Advice:
			c.ok("%s: only some create them", name)
			c.advise("check that they should create release tags", "%s: besides admins, %s may create them", name, who)
		case Unread:
			c.bypassUnread(w, name+": who may create them")
		case Problem:
			if problem("anyone with write access can create them") {
				create = append(create, w.ref)
			}
		}
		switch c.tagKept(w.ref) {
		case OK:
			c.ok("%s: nobody moves or deletes them", name)
		case Unread:
			c.bypassUnread(w, name+": who may move or delete them")
		default:
			if problem("they can be moved or deleted") {
				keep = append(keep, w.ref)
			}
		}
	}
	if len(create) > 0 {
		c.add(Finding{Level: Problem, Text: shownAll(create) + ": not only admins can create them",
			Change: &Change{What: "tag ruleset for " + shownAll(create), Now: "not only admins can create them", New: "only admins create them",
				ruleset: c.newRuleset("release tags: create", "tag", create, []github.BypassActor{{ID: adminRole, Type: "RepositoryRole", Mode: "always"}}, "creation")}})
	}
	if len(keep) > 0 {
		c.add(Finding{Level: Problem, Text: shownAll(keep) + ": they can be moved or deleted",
			Change: &Change{What: "tag ruleset for " + shownAll(keep), Now: "they can be moved or deleted", New: "nobody moves or deletes them, not even admins",
				Note:    "a wrong tag can then only be removed after switching this ruleset off",
				ruleset: c.newRuleset("release tags: keep", "tag", keep, nil, "update", "deletion")}})
	}
}

func (c *checker) bypassUnread(w wanted, what string) {
	level := Unread
	if !w.required {
		level = Advice
	}
	c.add(Finding{Level: level, Text: what + ": could not read it: GitHub shows who bypasses a ruleset only to those who may edit it" + c.adminHint()})
}

// tagCreation: OK if only admins (or nobody) create such tags, Advice if
// also single apps, teams or users do (named in who), Problem if it is open.
func (c *checker) tagCreation(ref string) (state Level, who string) {
	state = Problem
	for _, rs := range c.rule("tag", ref, "creation") {
		if rs.BypassActors == nil {
			if state == Problem {
				state = Unread
			}
			continue
		}
		var others []string
		role := false
		for _, a := range rs.BypassActors {
			switch {
			case isAdmin(a):
			case a.Type == "RepositoryRole":
				role = true
			default:
				others = append(others, fmt.Sprintf("%s %d", a.Type, a.ID))
			}
		}
		switch {
		case role: // a whole role below admin: as good as open
		case len(others) == 0:
			return OK, ""
		default:
			state, who = Advice, strings.Join(others, ", ")
		}
	}
	return state, who
}

func isAdmin(a github.BypassActor) bool {
	return a.Type == "RepositoryRole" && a.ID == adminRole || a.Type == "OrganizationAdmin"
}

// tagKept: OK if nobody can move or delete such tags.
func (c *checker) tagKept(ref string) Level {
	state := OK
	for _, ruleType := range []string{"update", "deletion"} {
		one := Problem
		for _, rs := range c.rule("tag", ref, ruleType) {
			if rs.BypassActors == nil {
				if one == Problem {
					one = Unread
				}
			} else if len(rs.BypassActors) == 0 {
				one = OK
				break
			}
		}
		if one == Problem {
			return Problem
		}
		if one == Unread {
			state = Unread
		}
	}
	return state
}

// branches checks the default branch and the branches of the profiles.
func (c *checker) branches() {
	def := "refs/heads/" + c.info.DefaultBranch
	refs := []wanted{{ref: def, required: true}}
	for _, w := range c.wantedRefs("refs/heads/") {
		if w.ref != def {
			refs = append(refs, w)
		}
	}
	if c.rulesetsErr != nil {
		c.unread(Unread, "branch rulesets", c.rulesetsErr)
		return
	}
	for _, w := range refs {
		c.branch(w)
	}
}

func (c *checker) branch(w wanted) {
	name := shown(w.ref)
	noDelete, noForce := c.rule("branch", w.ref, "deletion"), c.rule("branch", w.ref, "non_fast_forward")
	fine := len(noDelete) > 0 && len(noForce) > 0
	if !fine && !strings.ContainsAny(w.ref, "*?[") {
		// Maybe the older branch protection does it.
		p, err := c.gh.BranchProtection(c.repo, strings.TrimPrefix(w.ref, "refs/heads/"))
		if err != nil && !errors.Is(err, github.ErrNotFound) {
			level := Unread
			if !w.required {
				level = Advice
			}
			c.unread(level, name+": no ruleset protects it, and its branch protection", err)
			return
		}
		fine = err == nil && (len(noDelete) > 0 || !p.AllowsDeletion) && (len(noForce) > 0 || !p.AllowsForcePush)
	}
	const open = "it can be deleted or force-pushed"
	switch {
	case fine:
		c.ok("%s: no deletion, no force push", name)
	case !w.required:
		c.advise("protect it with a ruleset", "%s: %s (protected-ref: false allows that)", name, open)
	default:
		include := w.ref
		if w.ref == "refs/heads/"+c.info.DefaultBranch {
			include = "~DEFAULT_BRANCH"
		}
		c.add(Finding{Level: Problem, Text: name + ": " + open,
			Change: &Change{What: "branch ruleset for " + name, Now: open, New: "no deletion, no force push, not even by admins",
				ruleset: c.newRuleset("protect "+name, "branch", []string{include}, nil, "deletion", "non_fast_forward")}})
	}
}

// codeOwners checks who has to review changes to .placet/.
func (c *checker) codeOwners() {
	const byHand = "name the maintainers as owners of /.placet/ in CODEOWNERS, and require code owner reviews on the default branch"
	owned, err := c.placetOwned()
	switch {
	case err != nil:
		c.unread(Advice, "CODEOWNERS", err)
		return
	case !owned:
		c.advise(byHand, "no CODEOWNERS entry covers .placet/, so a change to the maintainers or profiles needs no maintainer's review")
		return
	}
	def := "refs/heads/" + c.info.DefaultBranch
	required := slices.ContainsFunc(c.rule("branch", def, "pull_request"), func(rs github.Ruleset) bool {
		return slices.ContainsFunc(rs.Rules, func(r github.Rule) bool { return r.Parameters.RequireCodeOwnerReview })
	})
	if !required {
		p, err := c.gh.BranchProtection(c.repo, c.info.DefaultBranch)
		if err != nil && !errors.Is(err, github.ErrNotFound) {
			c.unread(Advice, "required code owner reviews", err)
			return
		}
		required = err == nil && p.CodeOwnerReviews
	}
	if !required && c.rulesetsErr != nil {
		c.unread(Advice, "required code owner reviews", c.rulesetsErr)
		return
	}
	if !required {
		c.advise(byHand, "CODEOWNERS covers .placet/, but the default branch does not require code owner reviews")
		return
	}
	c.ok("changes to .placet/ need a review by its code owners")
}

func (c *checker) releases() {
	on, err := c.gh.ImmutableReleases(c.repo)
	switch {
	case err != nil:
		c.unread(Advice, "immutable releases", err)
	case on:
		c.ok("published releases are immutable")
	default:
		c.advise("switch on immutable releases, if you publish release assets", "published releases can be changed")
	}
}
