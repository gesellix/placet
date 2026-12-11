// Package github wraps the few GitHub API calls release-it needs, using the
// maintainer's gh login.
package github

import (
	"fmt"
	"net/url"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/cli/go-gh/v2/pkg/repository"
)

// Client calls the GitHub REST API.
type Client struct {
	rest *api.RESTClient
}

// NewClient uses the gh CLI's authentication (gh auth login, or GH_TOKEN).
func NewClient() (*Client, error) {
	rest, err := api.DefaultRESTClient()
	if err != nil {
		return nil, fmt.Errorf("GitHub authentication (run gh auth login): %w", err)
	}
	return &Client{rest: rest}, nil
}

// CurrentLogin returns the login of the authenticated user.
func (c *Client) CurrentLogin() (string, error) {
	var user struct {
		Login string `json:"login"`
	}
	if err := c.rest.Get("user", &user); err != nil {
		return "", err
	}
	return user.Login, nil
}

// Repo identifies a repository.
type Repo struct {
	Owner string
	Name  string
}

func (r Repo) String() string { return r.Owner + "/" + r.Name }

// CurrentRepo finds the repository of the current directory from its git
// remotes (or GH_REPO).
func CurrentRepo() (Repo, error) {
	r, err := repository.Current()
	if err != nil {
		return Repo{}, err
	}
	return Repo{Owner: r.Owner, Name: r.Name}, nil
}

// ParseRepo parses "owner/name".
func ParseRepo(s string) (Repo, error) {
	r, err := repository.Parse(s)
	if err != nil {
		return Repo{}, err
	}
	return Repo{Owner: r.Owner, Name: r.Name}, nil
}

// Role returns the user's role on the repository: admin, maintain, write,
// triage, read, or a custom role name.
func (c *Client) Role(repo Repo, login string) (string, error) {
	var perm struct {
		Permission string `json:"permission"`
		RoleName   string `json:"role_name"`
	}
	path := fmt.Sprintf("repos/%s/%s/collaborators/%s/permission",
		url.PathEscape(repo.Owner), url.PathEscape(repo.Name), url.PathEscape(login))
	if err := c.rest.Get(path, &perm); err != nil {
		return "", err
	}
	if perm.RoleName != "" {
		return perm.RoleName, nil
	}
	return perm.Permission, nil
}

// MayRelease reports whether a role counts as a maintainer role.
func MayRelease(role string) bool {
	return role == "admin" || role == "maintain"
}
