package github

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRulesets(t *testing.T) {
	const list = "/repos/o/r/rulesets?includes_parents=true&page=1&per_page=100"
	c := scripted(t,
		exchange{"GET", list, "", 200, `[{"id": 1, "target": "tag"}, {"id": 2, "target": "push"}, {"id": 3, "target": "branch"}]`},
		exchange{"GET", "/repos/o/r/rulesets/1?includes_parents=true", "", 200, `{"id": 1, "target": "tag", "enforcement": "active",
			"conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}}, "rules": [{"type": "creation"}], "bypass_actors": []}`},
		exchange{"GET", "/repos/o/r/rulesets/3?includes_parents=true", "", 200, `{"id": 3, "target": "branch",
			"rules": [{"type": "pull_request", "parameters": {"require_code_owner_review": true}}]}`},
	)
	got, err := c.Rulesets(testRepo)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	if got[0].BypassActors == nil || got[1].BypassActors != nil {
		t.Error("an empty bypass list and one left out must differ")
	}
	if got[0].Conditions.RefName.Include[0] != "refs/tags/v*" || !got[1].Rules[0].Parameters.RequireCodeOwnerReview {
		t.Errorf("%+v", got)
	}
}

func TestEnvironment(t *testing.T) {
	const uri = "/repos/o/r/environments/release"
	c := scripted(t,
		exchange{"GET", uri, "", 404, `{"message": "Not Found"}`},
		exchange{"GET", uri, "", 200, `{"protection_rules": [{"type": "required_reviewers"}], "deployment_branch_policy": null}`},
		exchange{"GET", uri, "", 200, `{"deployment_branch_policy": {"protected_branches": true, "custom_branch_policies": false}}`},
		exchange{"GET", uri, "", 200, `{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}`},
		exchange{"GET", uri + "/deployment-branch-policies?page=1&per_page=100", "", 200,
			`{"total_count": 2, "branch_policies": [{"name": "main", "type": "branch"}, {"name": "v*", "type": "tag"}]}`},
		exchange{"GET", uri, "", 403, `{"message": "Forbidden"}`},
	)
	if _, err := c.Environment(testRepo, "release"); !errors.Is(err, ErrNotFound) {
		t.Errorf("got %v", err)
	}
	for i, want := range []*Environment{
		{Name: "release", RequiredReviewers: true},
		{Name: "release", Limited: true, ProtectedBranchesOnly: true},
		{Name: "release", Limited: true, Refs: []string{"refs/heads/main", "refs/tags/v*"}},
	} {
		got, err := c.Environment(testRepo, "release")
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%d: %+v %v", i, got, err)
		}
	}
	if _, err := c.Environment(testRepo, "release"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("403: %v", err)
	}
}

func TestBranchProtection(t *testing.T) {
	const uri = "/repos/o/r/branches/release%2F1/protection"
	c := scripted(t,
		exchange{"GET", uri, "", 200, `{"allow_force_pushes": {"enabled": true}, "allow_deletions": {"enabled": false}, "required_pull_request_reviews": {"require_code_owner_reviews": true}}`},
		exchange{"GET", uri, "", 404, `{"message": "Branch not protected"}`},
		exchange{"GET", uri, "", 404, `{"message": "Not Found"}`},
	)
	p, err := c.BranchProtection(testRepo, "release/1")
	if err != nil || *p != (BranchProtection{AllowsForcePush: true, CodeOwnerReviews: true}) {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := c.BranchProtection(testRepo, "release/1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	// Without admin rights, GitHub does not say whether it is protected.
	if _, err := c.BranchProtection(testRepo, "release/1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestRepositorySettings(t *testing.T) {
	c := scripted(t,
		exchange{"GET", "/repos/o/r", "", 200, `{"default_branch": "trunk", "permissions": {"admin": true}}`},
		exchange{"GET", "/repos/o/r/actions/permissions/workflow", "", 200, `{"default_workflow_permissions": "read"}`},
		exchange{"GET", "/repos/o/r/actions/permissions/workflow", "", 200, `{}`},
		exchange{"GET", "/repos/o/r/immutable-releases", "", 200, `{"enabled": true}`},
		exchange{"GET", "/repos/o/r/contents/.github/workflows", "", 200, `[{"path": ".github/workflows/a.yml", "type": "file"}, {"path": ".github/workflows/d", "type": "dir"}]`},
		exchange{"GET", "/repos/o/r/contents/.github/workflows", "", 404, `{"message": "Not Found"}`},
	)
	if i, err := c.RepoInfo(testRepo); err != nil || *i != (RepoInfo{DefaultBranch: "trunk", Admin: true}) {
		t.Errorf("%+v %v", i, err)
	}
	if p, err := c.DefaultTokenPermission(testRepo); err != nil || p != "read" {
		t.Errorf("%q %v", p, err)
	}
	if _, err := c.DefaultTokenPermission(testRepo); err == nil {
		t.Error("no error for an empty answer")
	}
	if on, err := c.ImmutableReleases(testRepo); err != nil || !on {
		t.Errorf("%v %v", on, err)
	}
	if f, err := c.Files(testRepo, ".github/workflows"); err != nil || strings.Join(f, ",") != ".github/workflows/a.yml" {
		t.Errorf("%v %v", f, err)
	}
	if f, err := c.Files(testRepo, ".github/workflows"); err != nil || len(f) != 0 {
		t.Errorf("%v %v", f, err)
	}
}
