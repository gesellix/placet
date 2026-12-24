package cli

import (
	"github.com/gesellix/placet/internal/github"
)

type ghClient struct {
	c *github.Client
}

func newGHClient() (GitHub, error) {
	c, err := github.NewClient()
	if err != nil {
		return nil, err
	}
	return ghClient{c: c}, nil
}

func (g ghClient) CurrentLogin() (string, error) { return g.c.CurrentLogin() }

func (g ghClient) Role(repo github.Repo, login string) (string, error) {
	return g.c.Role(repo, login)
}

func (g ghClient) FileAt(repo github.Repo, path string) ([]byte, error) {
	return g.c.FileAt(repo, path, "")
}

func (g ghClient) EnvironmentExists(repo github.Repo, name string) (bool, error) {
	return g.c.EnvironmentExists(repo, name)
}

func (g ghClient) RepoInfo(repo github.Repo) (*github.RepoInfo, error) {
	return g.c.RepoInfo(repo)
}

func (g ghClient) Rulesets(repo github.Repo) ([]github.Ruleset, error) {
	return g.c.Rulesets(repo)
}

func (g ghClient) Environment(repo github.Repo, name string) (*github.Environment, error) {
	return g.c.Environment(repo, name)
}

func (g ghClient) BranchProtection(repo github.Repo, branch string) (*github.BranchProtection, error) {
	return g.c.BranchProtection(repo, branch)
}

func (g ghClient) DefaultTokenPermission(repo github.Repo) (string, error) {
	return g.c.DefaultTokenPermission(repo)
}

func (g ghClient) ImmutableReleases(repo github.Repo) (bool, error) {
	return g.c.ImmutableReleases(repo)
}

func (g ghClient) Files(repo github.Repo, dir string) ([]string, error) {
	return g.c.Files(repo, dir)
}

func (g ghClient) LimitEnvironment(repo github.Repo, env *github.Environment) error {
	return g.c.LimitEnvironment(repo, env)
}

func (g ghClient) CreateRuleset(repo github.Repo, r github.NewRuleset) error {
	return g.c.CreateRuleset(repo, r)
}

func (g ghClient) SetDefaultTokenPermission(repo github.Repo, permission string) error {
	return g.c.SetDefaultTokenPermission(repo, permission)
}
