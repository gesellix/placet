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
