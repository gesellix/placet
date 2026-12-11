package cli

import (
	"github.com/gesellix/release-it/internal/github"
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

func (g ghClient) Role(repo, login string) (string, error) {
	r, err := github.ParseRepo(repo)
	if err != nil {
		return "", err
	}
	return g.c.Role(r, login)
}
