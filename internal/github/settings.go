package github

// The repository settings placet relies on.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"
)

// RepoInfo is what the settings checks need to know about a repository.
type RepoInfo struct {
	DefaultBranch string
	Admin         bool // the login administers the repository
}

// RepoInfo reads the repository.
func (c *Client) RepoInfo(repo Repo) (*RepoInfo, error) {
	var r struct {
		DefaultBranch string `json:"default_branch"`
		Permissions   struct {
			Admin bool `json:"admin"`
		} `json:"permissions"`
	}
	if err := c.get(repoPath(repo, ""), &r); err != nil {
		return nil, err
	}
	return &RepoInfo{DefaultBranch: r.DefaultBranch, Admin: r.Permissions.Admin}, nil
}

// Ruleset is a branch or tag ruleset, of the repository or its owner.
type Ruleset struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Target      string `json:"target"`      // "branch", "tag", ...
	Enforcement string `json:"enforcement"` // "active", "evaluate", "disabled"
	Conditions  struct {
		RefName struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"ref_name"`
	} `json:"conditions"`
	Rules []Rule `json:"rules"`
	// BypassActors is nil when GitHub leaves it out: it shows them only to
	// those who may edit the ruleset. An empty list means nobody.
	BypassActors []BypassActor `json:"bypass_actors"`
}

// Rule is one rule of a ruleset.
type Rule struct {
	Type       string `json:"type"`
	Parameters struct {
		RequireCodeOwnerReview bool `json:"require_code_owner_review"`
	} `json:"parameters"`
}

// BypassActor may bypass a ruleset.
type BypassActor struct {
	ID   int64  `json:"actor_id"`
	Type string `json:"actor_type"`
	Mode string `json:"bypass_mode"`
}

// Rulesets returns the branch and tag rulesets that apply to the
// repository, with their rules.
func (c *Client) Rulesets(repo Repo) ([]Ruleset, error) {
	// The listing names neither the rules nor a total.
	list, err := listPages(c, repoPath(repo, "rulesets"), url.Values{"includes_parents": {"true"}}, func(p *[]Ruleset) (int, []Ruleset) {
		return math.MaxInt, *p
	})
	if err != nil {
		return nil, err
	}
	var out []Ruleset
	for _, l := range list {
		if l.Target != "branch" && l.Target != "tag" {
			continue
		}
		var r Ruleset
		if err := c.get(repoPath(repo, "rulesets/%d", l.ID)+"?includes_parents=true", &r); err != nil {
			return nil, fmt.Errorf("ruleset %q: %w", l.Name, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// Environment is a deployment environment.
type Environment struct {
	Name string
	// RequiredReviewers: a deployment waits for an approval.
	RequiredReviewers bool
	// ProtectedBranchesOnly and Refs limit which refs may deploy; with
	// neither (Limited is false), all may.
	Limited               bool
	ProtectedBranchesOnly bool
	Refs                  []string // patterns such as refs/tags/v*

	// What LimitEnvironment has to send again to keep it.
	Reviewers         []Reviewer
	PreventSelfReview bool
	WaitTimer         int // minutes
	// NoAdminBypass: admins cannot skip the rules either. The API to change
	// an Environment does not document this one.
	NoAdminBypass bool
}

// Reviewer is a user or team that approves deployments.
type Reviewer struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}

// Environment reads an Environment; ErrNotFound if there is none of that
// name.
func (c *Client) Environment(repo Repo, name string) (*Environment, error) {
	path := repoPath(repo, "environments/%s", url.PathEscape(name))
	var r struct {
		Rules []struct {
			Type              string `json:"type"`
			WaitTimer         int    `json:"wait_timer"`
			PreventSelfReview bool   `json:"prevent_self_review"`
			Reviewers         []struct {
				Type     string `json:"type"`
				Reviewer struct {
					ID int64 `json:"id"`
				} `json:"reviewer"`
			} `json:"reviewers"`
		} `json:"protection_rules"`
		AdminsBypass *bool `json:"can_admins_bypass"`
		Policy       *struct {
			Protected bool `json:"protected_branches"`
			Custom    bool `json:"custom_branch_policies"`
		} `json:"deployment_branch_policy"`
	}
	if err := c.get(path, &r); err != nil {
		if NotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	env := &Environment{Name: name, NoAdminBypass: r.AdminsBypass != nil && !*r.AdminsBypass}
	for _, rule := range r.Rules {
		switch rule.Type {
		case "required_reviewers":
			env.RequiredReviewers = true
			env.PreventSelfReview = rule.PreventSelfReview
			for _, v := range rule.Reviewers {
				env.Reviewers = append(env.Reviewers, Reviewer{Type: v.Type, ID: v.Reviewer.ID})
			}
		case "wait_timer":
			env.WaitTimer = rule.WaitTimer
		}
	}
	if r.Policy == nil {
		return env, nil
	}
	env.Limited, env.ProtectedBranchesOnly = true, r.Policy.Protected
	if !r.Policy.Custom {
		return env, nil
	}
	type policy struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	policies, err := listPages(c, path+"/deployment-branch-policies", nil, func(p *struct {
		Total    int      `json:"total_count"`
		Policies []policy `json:"branch_policies"`
	}) (int, []policy) {
		return p.Total, p.Policies
	})
	if err != nil {
		return nil, fmt.Errorf("the refs it is limited to: %w", err)
	}
	for _, p := range policies {
		kind := "refs/heads/"
		if p.Type == "tag" {
			kind = "refs/tags/"
		}
		env.Refs = append(env.Refs, kind+p.Name)
	}
	return env, nil
}

// BranchProtection is a classic branch protection rule, the older
// alternative to a ruleset.
type BranchProtection struct {
	AllowsForcePush, AllowsDeletion bool
	CodeOwnerReviews                bool
}

// BranchProtection reads the classic protection of a branch; ErrNotFound if
// it has none. Reading it needs admin rights.
func (c *Client) BranchProtection(repo Repo, branch string) (*BranchProtection, error) {
	type enabled struct {
		Enabled bool `json:"enabled"`
	}
	var r struct {
		ForcePush enabled `json:"allow_force_pushes"`
		Deletion  enabled `json:"allow_deletions"`
		Reviews   struct {
			CodeOwners bool `json:"require_code_owner_reviews"`
		} `json:"required_pull_request_reviews"`
	}
	if err := c.get(repoPath(repo, "branches/%s/protection", url.PathEscape(branch)), &r); err != nil {
		// Without the rights, GitHub answers 404 as well, with another text.
		var httpErr *api.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound && strings.Contains(strings.ToLower(httpErr.Message), "branch not protected") {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &BranchProtection{AllowsForcePush: r.ForcePush.Enabled, AllowsDeletion: r.Deletion.Enabled, CodeOwnerReviews: r.Reviews.CodeOwners}, nil
}

// DefaultTokenPermission returns what GITHUB_TOKEN may do in workflows
// without a permissions block: "read" or "write".
func (c *Client) DefaultTokenPermission(repo Repo) (string, error) {
	var r struct {
		Default string `json:"default_workflow_permissions"`
	}
	if err := c.get(repoPath(repo, "actions/permissions/workflow"), &r); err != nil {
		return "", err
	}
	if r.Default == "" {
		return "", errors.New("GitHub named no default permission")
	}
	return r.Default, nil
}

// ImmutableReleases reports whether published releases are immutable.
func (c *Client) ImmutableReleases(repo Repo) (bool, error) {
	var r struct {
		Enabled bool `json:"enabled"`
	}
	err := c.get(repoPath(repo, "immutable-releases"), &r)
	return r.Enabled, err
}

// Files lists the files directly in a directory on the default branch, as
// paths from the repository root; none if it does not exist.
func (c *Client) Files(repo Repo, dir string) ([]string, error) {
	var entries []struct {
		Path string `json:"path"`
		Type string `json:"type"`
	}
	if err := c.get(repoPath(repo, "contents/%s", dir), &entries); err != nil {
		if NotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type == "file" {
			out = append(out, e.Path)
		}
	}
	return out, nil
}

// send writes a setting. Only a call that may run twice is retried.
func (c *Client) send(method, path string, body any, again bool) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	call := func() error {
		return c.rest.DoWithContext(c.context(), method, path, bytes.NewReader(data), nil)
	}
	if again {
		return c.retry(call)
	}
	return call()
}

// LimitEnvironment creates the Environment, or limits an existing one, so
// that only env.Refs may deploy. The reviewers and the wait timer in env are
// sent again: GitHub does not document that it keeps what is left out.
func (c *Client) LimitEnvironment(repo Repo, env *Environment) error {
	path := repoPath(repo, "environments/%s", url.PathEscape(env.Name))
	body := map[string]any{
		"deployment_branch_policy": map[string]bool{"protected_branches": false, "custom_branch_policies": true},
	}
	if len(env.Reviewers) > 0 {
		body["reviewers"] = env.Reviewers
		body["prevent_self_review"] = env.PreventSelfReview
	}
	if env.WaitTimer > 0 {
		body["wait_timer"] = env.WaitTimer
	}
	// From here until its refs are added, nothing can deploy to it.
	if err := c.send(http.MethodPut, path, body, true); err != nil {
		return err
	}
	for i, ref := range env.Refs {
		kind, name := "branch", strings.TrimPrefix(ref, "refs/heads/")
		if t, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
			kind, name = "tag", t
		}
		err := c.send(http.MethodPost, path+"/deployment-branch-policies", map[string]string{"name": name, "type": kind}, true)
		var httpErr *api.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusSeeOther {
			continue // it is there already, for example from a first attempt
		}
		if err != nil {
			return fmt.Errorf("the environment is limited now, but these refs are still to be allowed in it by hand: %s: %w", strings.Join(env.Refs[i:], ", "), err)
		}
	}
	return nil
}

// NewRuleset is a ruleset to create.
type NewRuleset struct {
	Name         string
	Target       string   // "branch" or "tag"
	Include      []string // ref patterns, or ~DEFAULT_BRANCH
	Rules        []string // rule types without parameters
	BypassActors []BypassActor
}

// CreateRuleset creates an active ruleset.
func (c *Client) CreateRuleset(repo Repo, r NewRuleset) error {
	rules := make([]map[string]string, 0, len(r.Rules))
	for _, t := range r.Rules {
		rules = append(rules, map[string]string{"type": t})
	}
	return c.send(http.MethodPost, repoPath(repo, "rulesets"), map[string]any{
		"name":          r.Name,
		"target":        r.Target,
		"enforcement":   "active",
		"conditions":    map[string]any{"ref_name": map[string][]string{"include": r.Include, "exclude": {}}},
		"rules":         rules,
		"bypass_actors": append([]BypassActor{}, r.BypassActors...),
	}, false)
}

// SetDefaultTokenPermission sets what GITHUB_TOKEN may do in workflows
// without a permissions block: "read" or "write".
func (c *Client) SetDefaultTokenPermission(repo Repo, permission string) error {
	return c.send(http.MethodPut, repoPath(repo, "actions/permissions/workflow"), map[string]string{"default_workflow_permissions": permission}, true)
}
