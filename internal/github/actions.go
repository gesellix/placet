package github

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"
)

// maxDownload bounds artifact and blob downloads.
const maxDownload = 64 << 20

// NewClientWithToken uses an explicit token, for example the job's
// GITHUB_TOKEN on a runner.
func NewClientWithToken(token string) (*Client, error) {
	if token == "" {
		return nil, errors.New("no GitHub token (is GITHUB_TOKEN passed to the step?)")
	}
	rest, err := api.NewRESTClient(api.ClientOptions{AuthToken: token, Host: host, Timeout: apiTimeout})
	if err != nil {
		return nil, err
	}
	return &Client{rest: rest}, nil
}

// NewClientWithTransport is NewClientWithToken over the given transport,
// for tests of code that uses a Client.
func NewClientWithTransport(token string, rt http.RoundTripper) (*Client, error) {
	rest, err := api.NewRESTClient(api.ClientOptions{AuthToken: token, Host: host, Timeout: apiTimeout, Transport: rt})
	if err != nil {
		return nil, err
	}
	return &Client{rest: rest}, nil
}

// repoPath builds "repos/<owner>/<name>" and, if format is not empty,
// "/<path>" (GitHub answers 404 to a trailing slash).
func repoPath(repo Repo, format string, args ...any) string {
	base := fmt.Sprintf("repos/%s/%s", url.PathEscape(repo.Owner), url.PathEscape(repo.Name))
	if format == "" {
		return base
	}
	return base + "/" + fmt.Sprintf(format, args...)
}

// RepoID returns the repository's numeric ID, which survives renames.
func (c *Client) RepoID(repo Repo) (string, error) {
	var r struct {
		ID int64 `json:"id"`
	}
	if err := c.get(repoPath(repo, ""), &r); err != nil {
		return "", err
	}
	return strconv.FormatInt(r.ID, 10), nil
}

// Run is a workflow run. HeadBranch is the branch or tag it runs on, except
// that GitHub sometimes gives the release's target branch for a run of a
// release event, which always runs on the release's tag.
type Run struct {
	ID         int64  `json:"id"`
	Attempt    int    `json:"run_attempt"`
	Status     string `json:"status"`
	Path       string `json:"path"`
	HeadBranch string `json:"head_branch"`
	HeadSHA    string `json:"head_sha"`
	Event      string `json:"event"`
	HTMLURL    string `json:"html_url"`
	Actor      struct {
		Login string `json:"login"`
	} `json:"actor"`
}

// Active reports whether the run is still going (or waiting to).
func (r *Run) Active() bool {
	switch r.Status {
	case "queued", "in_progress", "waiting", "pending", "requested":
		return true
	}
	return false
}

// Workflow returns the run's workflow file, without the "@ref" GitHub
// appends for some events.
func (r *Run) Workflow() string {
	p, _, _ := strings.Cut(r.Path, "@")
	return p
}

// Run returns one workflow run.
func (c *Client) Run(repo Repo, id int64) (*Run, error) {
	var r Run
	if err := c.get(repoPath(repo, "actions/runs/%d", id), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// activeStatuses are the run states Run.Active counts as active.
var activeStatuses = []string{"waiting", "in_progress", "queued", "pending", "requested"}

// ActiveRuns returns runs that are waiting or in progress, newest first per
// status.
func (c *Client) ActiveRuns(repo Repo) ([]Run, error) {
	var out []Run
	for _, status := range activeStatuses {
		runs, err := listPages(c, repoPath(repo, "actions/runs"), url.Values{"status": {status}}, func(p *struct {
			Total int   `json:"total_count"`
			Runs  []Run `json:"workflow_runs"`
		}) (int, []Run) {
			return p.Total, p.Runs
		})
		if err != nil {
			return nil, err
		}
		out = append(out, runs...)
	}
	return out, nil
}

// CommitRuns returns every run of the commit, whatever its state, newest
// first. Unlike the status filter of ActiveRuns, the head_sha filter also
// lists a run that started a moment ago.
func (c *Client) CommitRuns(repo Repo, sha string) ([]Run, error) {
	return listPages(c, repoPath(repo, "actions/runs"), url.Values{"head_sha": {sha}}, func(p *struct {
		Total int   `json:"total_count"`
		Runs  []Run `json:"workflow_runs"`
	}) (int, []Run) {
		return p.Total, p.Runs
	})
}

// TagCommit returns the commit a tag points to; an annotated tag is
// followed to its commit.
func (c *Client) TagCommit(repo Repo, tag string) (string, error) {
	var r struct {
		SHA string `json:"sha"`
	}
	if err := c.get(repoPath(repo, "commits/%s", url.PathEscape("refs/tags/"+tag)), &r); err != nil {
		return "", err
	}
	if r.SHA == "" {
		return "", fmt.Errorf("GitHub named no commit for tag %s", tag)
	}
	return r.SHA, nil
}

// CommitTags returns the names of the tags that point to a commit, annotated
// tags included.
func (c *Client) CommitTags(repo Repo, sha string) ([]string, error) {
	type tag struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	// This listing names no total: a page that is not full is the last one.
	tags, err := listPages(c, repoPath(repo, "tags"), nil, func(p *[]tag) (int, []tag) {
		return math.MaxInt, *p
	})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, t := range tags {
		if t.Commit.SHA == sha {
			names = append(names, t.Name)
		}
	}
	return names, nil
}

// pageSize and maxPages bound a listing: 100 entries per page, at most 2000
// entries.
const (
	pageSize = 100
	maxPages = 20
)

// listPages reads every page of a listing. items returns the total count
// and the entries of one page.
func listPages[P any, T any](c *Client, path string, query url.Values, items func(*P) (int, []T)) ([]T, error) {
	var out []T
	for page := 1; page <= maxPages; page++ {
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set("per_page", strconv.Itoa(pageSize))
		q.Set("page", strconv.Itoa(page))
		var p P
		if err := c.get(path+"?"+q.Encode(), &p); err != nil {
			return nil, err
		}
		total, entries := items(&p)
		out = append(out, entries...)
		if len(entries) < pageSize || len(out) >= total {
			return out, nil
		}
	}
	return nil, fmt.Errorf("more than %d entries in %s", maxPages*pageSize, path)
}

// Job is one job of a workflow run: one matrix leg, one attempt.
type Job struct {
	ID         int64  `json:"id"`
	RunID      int64  `json:"run_id"`
	RunAttempt int    `json:"run_attempt"`
	Status     string `json:"status"`
	// Name is the name GitHub shows: the job ID or its "name:", with
	// matrix values in parentheses.
	Name string `json:"name"`
}

// Job returns a job by its ID, which is the check run ID in its OIDC token.
func (c *Client) Job(repo Repo, id int64) (*Job, error) {
	var j Job
	if err := c.get(repoPath(repo, "actions/jobs/%d", id), &j); err != nil {
		return nil, err
	}
	return &j, nil
}

// Artifact is a workflow artifact.
type Artifact struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Expired bool   `json:"expired"`
}

// Artifacts lists a run's artifacts, optionally by exact name.
func (c *Client) Artifacts(repo Repo, runID int64, name string) ([]Artifact, error) {
	q := url.Values{}
	if name != "" {
		q.Set("name", name)
	}
	return listPages(c, repoPath(repo, "actions/runs/%d/artifacts", runID), q, func(p *struct {
		Total     int        `json:"total_count"`
		Artifacts []Artifact `json:"artifacts"`
	}) (int, []Artifact) {
		return p.Total, p.Artifacts
	})
}

// ArtifactFile downloads an artifact and returns one file from its ZIP.
func (c *Client) ArtifactFile(repo Repo, artifactID int64, file string) ([]byte, error) {
	var data []byte
	err := c.retry(func() error {
		resp, err := c.rest.RequestWithContext(c.context(), http.MethodGet, repoPath(repo, "actions/artifacts/%d/zip", artifactID), http.NoBody)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		data, err = io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("download artifact %d: %w", artifactID, err)
	}
	if len(data) > maxDownload {
		return nil, fmt.Errorf("%w: too large", ErrBadArtifact)
	}
	return fileFromZip(data, file)
}

// ErrBadArtifact is returned by ArtifactFile for an artifact that was
// downloaded but does not hold the file in readable form. Any job of a run
// can upload one, so callers skip it instead of giving up.
var ErrBadArtifact = errors.New("unusable artifact")

func fileFromZip(data []byte, name string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadArtifact, err)
	}
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		if f.UncompressedSize64 > maxDownload {
			return nil, fmt.Errorf("%w: %s is too large", ErrBadArtifact, name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBadArtifact, err)
		}
		defer func() { _ = rc.Close() }()
		content, err := io.ReadAll(io.LimitReader(rc, maxDownload))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrBadArtifact, name, err)
		}
		return content, nil
	}
	return nil, fmt.Errorf("%w: it holds no %s", ErrBadArtifact, name)
}

// PendingDeployment is an environment a run waits for.
type PendingDeployment struct {
	EnvironmentID   int64
	EnvironmentName string
	CanApprove      bool
}

// PendingDeployments lists the environments the run waits for.
func (c *Client) PendingDeployments(repo Repo, runID int64) ([]PendingDeployment, error) {
	var raw []struct {
		Environment struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"environment"`
		CanApprove bool `json:"current_user_can_approve"`
	}
	if err := c.get(repoPath(repo, "actions/runs/%d/pending_deployments", runID), &raw); err != nil {
		return nil, err
	}
	out := make([]PendingDeployment, 0, len(raw))
	for _, r := range raw {
		out = append(out, PendingDeployment{EnvironmentID: r.Environment.ID, EnvironmentName: r.Environment.Name, CanApprove: r.CanApprove})
	}
	return out, nil
}

// ApproveDeployment approves the run's pending deployment to one
// environment.
func (c *Client) ApproveDeployment(repo Repo, runID, environmentID int64, comment string) error {
	body, err := json.Marshal(map[string]any{
		"environment_ids": []int64{environmentID},
		"state":           "approved",
		"comment":         comment,
	})
	if err != nil {
		return err
	}
	return c.rest.DoWithContext(c.context(), http.MethodPost, repoPath(repo, "actions/runs/%d/pending_deployments", runID), bytes.NewReader(body), nil)
}

// CreateBlob stores data as a git blob and returns its SHA.
func (c *Client) CreateBlob(repo Repo, data []byte) (string, error) {
	body, err := json.Marshal(map[string]string{
		"content":  base64.StdEncoding.EncodeToString(data),
		"encoding": "base64",
	})
	if err != nil {
		return "", err
	}
	var r struct {
		SHA string `json:"sha"`
	}
	// Creating the same blob twice is harmless: it has the same SHA.
	if err := c.retry(func() error {
		return c.rest.DoWithContext(c.context(), http.MethodPost, repoPath(repo, "git/blobs"), bytes.NewReader(body), &r)
	}); err != nil {
		return "", err
	}
	return r.SHA, nil
}

// CreateRef creates ref (without "refs/") pointing at sha. A ref may point
// at a blob directly (observed in the spike).
func (c *Client) CreateRef(repo Repo, ref, sha string) error {
	body, err := json.Marshal(map[string]string{"ref": "refs/" + ref, "sha": sha})
	if err != nil {
		return err
	}
	return c.rest.DoWithContext(c.context(), http.MethodPost, repoPath(repo, "git/refs"), bytes.NewReader(body), nil)
}

// NotFound reports whether err is GitHub's 404. Right after an upload,
// the artifact list can name an artifact whose archive still answers 404.
func NotFound(err error) bool {
	var httpErr *api.HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound
}

// RefExists reports whether CreateRef failed because the ref exists.
func RefExists(err error) bool {
	var httpErr *api.HTTPError
	return errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnprocessableEntity &&
		strings.Contains(strings.ToLower(httpErr.Message), "already exists")
}

// DeleteRef deletes ref (without "refs/"); one that does not exist (any
// more) is fine. It also runs when the client's context has ended.
func (c *Client) DeleteRef(repo Repo, ref string) error {
	c = c.cleanup()
	err := c.retry(func() error {
		return c.rest.DoWithContext(c.context(), http.MethodDelete, repoPath(repo, "git/refs/%s", ref), nil, nil)
	})
	var httpErr *api.HTTPError
	if errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusNotFound ||
		httpErr.StatusCode == http.StatusUnprocessableEntity && strings.Contains(strings.ToLower(httpErr.Message), "does not exist")) {
		return nil
	}
	return err
}

// RefSHA returns what ref (without "refs/") points at, empty if it does not
// exist. Like DeleteRef, it also runs when the client's context has ended.
func (c *Client) RefSHA(repo Repo, ref string) (string, error) {
	var r struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := c.cleanup().get(repoPath(repo, "git/ref/%s", ref), &r); err != nil {
		if NotFound(err) {
			return "", nil
		}
		return "", err
	}
	return r.Object.SHA, nil
}

// RefBlob returns the content of the blob ref (without "refs/") points at.
// found is false while the ref does not exist.
func (c *Client) RefBlob(repo Repo, ref string) (data []byte, found bool, err error) {
	var r struct {
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if err := c.get(repoPath(repo, "git/ref/%s", ref), &r); err != nil {
		var httpErr *api.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound {
			return nil, false, nil
		}
		return nil, false, err
	}
	if r.Object.Type != "blob" {
		return nil, true, fmt.Errorf("refs/%s points at a %s, not a blob", ref, r.Object.Type)
	}
	var blob struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		Size     int64  `json:"size"`
	}
	if err := c.get(repoPath(repo, "git/blobs/%s", r.Object.SHA), &blob); err != nil {
		return nil, true, err
	}
	if blob.Encoding != "base64" {
		return nil, true, fmt.Errorf("blob encoding %q", blob.Encoding)
	}
	if blob.Size > maxDownload {
		return nil, true, errors.New("payload too large")
	}
	data, err = base64.StdEncoding.DecodeString(strings.ReplaceAll(blob.Content, "\n", ""))
	if err != nil {
		return nil, true, fmt.Errorf("blob content: %w", err)
	}
	return data, true, nil
}

// ErrNotFound is returned by FileAt for a file that does not exist at the
// given commit, and by Environment and BranchProtection.
var ErrNotFound = errors.New("not found")

// maxFile bounds a file read through the contents API, which answers with
// the content inline only up to 1 MiB.
const maxFile = 1 << 20

// FileAt returns the content of a file (a slash-separated path from the
// repository root) at a commit, branch or tag.
func (c *Client) FileAt(repo Repo, path, ref string) ([]byte, error) {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	var r struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
		Size     int64  `json:"size"`
	}
	p := repoPath(repo, "contents/%s", strings.Join(segs, "/"))
	if ref != "" { // empty: the default branch
		p += "?ref=" + url.QueryEscape(ref)
	}
	if err := c.get(p, &r); err != nil {
		var httpErr *api.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("read %s at %s: %w", path, ref, err)
	}
	if r.Type != "file" {
		return nil, fmt.Errorf("%s at %s is a %s, not a file", path, ref, r.Type)
	}
	if r.Size > maxFile || r.Encoding != "base64" {
		return nil, fmt.Errorf("%s at %s is too large (%d bytes)", path, ref, r.Size)
	}
	data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(r.Content, "\n", ""))
	if err != nil {
		return nil, fmt.Errorf("%s at %s: %w", path, ref, err)
	}
	return data, nil
}

// EnvironmentExists reports whether the repository has an Environment of
// that name.
func (c *Client) EnvironmentExists(repo Repo, name string) (bool, error) {
	var env struct {
		Name string `json:"name"`
	}
	err := c.get(repoPath(repo, "environments/%s", url.PathEscape(name)), &env)
	var httpErr *api.HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound {
		return false, nil
	}
	return err == nil, err
}
