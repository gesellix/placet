package github

// Reading the repository settings placet relies on. Nothing here writes.

import (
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
}

// Environment reads an Environment; ErrNotFound if there is none of that
// name.
func (c *Client) Environment(repo Repo, name string) (*Environment, error) {
	path := repoPath(repo, "environments/%s", url.PathEscape(name))
	var r struct {
		Rules []struct {
			Type string `json:"type"`
		} `json:"protection_rules"`
		Policy *struct {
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
	env := &Environment{Name: name}
	for _, rule := range r.Rules {
		env.RequiredReviewers = env.RequiredReviewers || rule.Type == "required_reviewers"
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
