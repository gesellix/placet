// Package github wraps the few GitHub API calls placet needs, using the
// maintainer's gh login.
package github

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/cli/go-gh/v2/pkg/repository"
)

// Client calls the GitHub REST API.
type Client struct {
	rest    *api.RESTClient
	ctx     context.Context     // nil: not cancelable (see WithContext)
	sleepFn func(time.Duration) // tests replace the waits between retries
}

// WithContext returns a client whose requests, and the waits between their
// retries, end when ctx does. The context belongs to the whole command, so
// it is bound once instead of passed to each call.
func (c *Client) WithContext(ctx context.Context) *Client {
	bound := *c
	bound.ctx = ctx
	return &bound
}

// cleanup returns the client for steps that must also run after the
// command's context has ended; the request timeout still bounds them.
func (c *Client) cleanup() *Client {
	return c.WithContext(context.WithoutCancel(c.context()))
}

func (c *Client) context() context.Context {
	if c.ctx == nil {
		return context.Background()
	}
	return c.ctx
}

// host is the only GitHub host placet works with: the runner's tokens are
// checked against github.com's issuer.
const host = "github.com"

// NewClient uses the gh CLI's authentication for github.com (gh auth login,
// GH_TOKEN or GITHUB_TOKEN), also when GH_HOST or the gh configuration name
// another host.
func NewClient() (*Client, error) {
	// The options are completed from the gh configuration, as with
	// api.DefaultRESTClient, which sets no timeout.
	rest, err := api.NewRESTClient(api.ClientOptions{Host: host, Timeout: apiTimeout})
	if err != nil {
		return nil, fmt.Errorf("GitHub authentication (run gh auth login, or set GH_TOKEN): %w", err)
	}
	return &Client{rest: rest}, nil
}

// CurrentLogin returns the login of the authenticated user.
func (c *Client) CurrentLogin() (string, error) {
	var user struct {
		Login string `json:"login"`
	}
	if err := c.get("user", &user); err != nil {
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

// ParseRepo parses "owner/name".
func ParseRepo(s string) (Repo, error) {
	r, err := repository.ParseWithHost(s, host)
	if err != nil {
		return Repo{}, err
	}
	if !strings.EqualFold(r.Host, host) {
		return Repo{}, fmt.Errorf("repository on %s: placet works with github.com only", r.Host)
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
	if err := c.get(path, &perm); err != nil {
		return "", err
	}
	if perm.RoleName != "" {
		return perm.RoleName, nil
	}
	return perm.Permission, nil
}
