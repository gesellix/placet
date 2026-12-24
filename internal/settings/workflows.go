package settings

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/workflows"
)

// workflows checks the workflow files on the default branch, and the default
// permission of GITHUB_TOKEN, which applies to those that set none.
func (c *checker) workflows() {
	paths, err := c.gh.Files(c.repo, workflows.Dir)
	if err != nil {
		c.unread(Unread, "the workflows in "+workflows.Dir, err)
		c.tokenPermission(nil, false)
		return
	}
	paths = slices.DeleteFunc(paths, func(p string) bool { return path.Ext(p) != ".yml" && path.Ext(p) != ".yaml" })
	complete := true
	contents, errs := c.readAll(paths)
	for i, p := range paths {
		data, err := contents[i], errs[i]
		if err != nil {
			c.unread(Unread, "workflow "+p, err)
			complete = false
			continue
		}
		f, err := workflows.Parse(p, data)
		if err != nil {
			c.add(Finding{Level: Problem, Text: fmt.Sprintf("workflow %s does not parse, so it was not checked: %v", p, err), ByHand: "correct the file"})
			complete = false
			continue
		}
		c.files[p] = f
	}
	var files []*workflows.File
	for _, p := range paths {
		if f := c.files[p]; f != nil {
			files = append(files, f)
		}
	}
	c.tokenPermission(files, complete)
	for _, p := range c.set.Workflows() {
		c.pullRequests(p, slices.Contains(paths, p))
	}
	c.idTokens(files)
}

// readAll reads files side by side, a few at a time.
func (c *checker) readAll(paths []string) ([][]byte, []error) {
	contents, errs := make([][]byte, len(paths)), make([]error, len(paths))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 5)
	for i, p := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			contents[i], errs[i] = c.gh.FileAt(c.repo, p)
		}()
	}
	wg.Wait()
	return contents, errs
}

// tokenPermission plans to switch the default to read. That can break
// workflows without a permissions block, so the note names them; it can be
// switched back.
func (c *checker) tokenPermission(files []*workflows.File, complete bool) {
	var unset []string
	for _, f := range files {
		if !f.SetsPermissions() {
			unset = append(unset, path.Base(f.Path))
		}
	}
	list := strings.Join(unset, ", ")
	perm, err := c.gh.DefaultTokenPermission(c.repo)
	switch {
	case err != nil:
		c.unread(Unread, "the default permission of GITHUB_TOKEN", err)
	case perm != "read":
		note := ""
		if len(unset) > 0 {
			note = "these workflows have no permissions block and may fail then; add one to them first: " + list
		} else if !complete {
			note = "not every workflow could be checked; one without a permissions block may fail then"
		}
		c.add(Finding{Level: Problem, Text: "the default permission of GITHUB_TOKEN is " + perm + ", so workflows without a permissions block can change the repository",
			Change: &Change{What: "default permission of GITHUB_TOKEN", Now: perm, New: "read", Note: note, token: "read"}})
		return
	default:
		c.ok("the default permission of GITHUB_TOKEN is read")
	}
	if len(unset) > 0 {
		c.advise("add a permissions block to them", "workflows that rely on the default permission of GITHUB_TOKEN: %s", list)
	}
}

// pullRequests checks that no pull request event starts a workflow of a
// profile. deliver refuses such runs, but the job would still start.
func (c *checker) pullRequests(p string, exists bool) {
	f := c.files[p]
	if f == nil {
		if !exists {
			c.add(Finding{Level: Problem, Text: "workflow " + p + " does not exist on the default branch", ByHand: "see placet profiles check"})
		}
		return
	}
	var events []string
	for _, e := range f.Events() {
		if strings.HasPrefix(e, "pull_request") {
			events = append(events, e)
		}
	}
	if len(events) > 0 {
		c.add(Finding{Level: Problem, Text: fmt.Sprintf("workflow %s is also started by %s", p, strings.Join(events, ", ")),
			ByHand: "move the job that receives secrets to a workflow without pull request events"})
		return
	}
	c.ok("workflow %s: no pull request starts it", p)
}

// idTokens looks for jobs that can request an OIDC token from a profile's
// Environment without being a job of a profile (guide, section 8).
func (c *checker) idTokens(files []*workflows.File) {
	type place struct{ file, job string }
	profiled := map[place]bool{} // may be a profile's job
	for _, p := range c.set.Profiles() {
		f := c.files[p.Workflow]
		if f == nil {
			continue
		}
		jobs, _ := f.Candidates(func(p string) *workflows.File { return c.files[p] })
		for _, j := range jobs {
			if j.Shown == "" || p.MatchesJob(j.Shown) {
				profiled[place{j.File, j.Job}] = true
			}
		}
	}
	envs := map[string]bool{}
	for _, p := range c.set.Profiles() {
		envs[p.Environment] = true
	}
	for _, f := range files {
		for _, id := range f.JobIDs() {
			env := f.Jobs[id].EnvironmentName()
			if envs[env] && f.MayRequestIDToken(id) && !profiled[place{f.Path, id}] {
				c.advise("give that job an Environment of its own, and have the service that accepts its token require it",
					"job %s in %s has id-token: write and shares environment %s with jobs that receive secrets", id, f.Path, env)
			}
		}
	}
}

// placetOwned reports whether CODEOWNERS names an owner for .placet/. The
// last line that fits counts, and only the first of the files is used.
func (c *checker) placetOwned() (bool, error) {
	for _, p := range []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"} {
		data, err := c.gh.FileAt(c.repo, p)
		if errors.Is(err, github.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		owned := false
		for line := range strings.Lines(string(data)) {
			line, _, _ = strings.Cut(line, "#")
			if fields := strings.Fields(line); len(fields) > 0 && ownsPlacet(fields[0]) {
				owned = len(fields) > 1
			}
		}
		return owned, nil
	}
	return false, nil
}

// ownsPlacet reports whether a CODEOWNERS pattern covers all of .placet/.
func ownsPlacet(pattern string) bool {
	switch strings.TrimPrefix(pattern, "/") {
	case "*", "**", ".placet", ".placet/", ".placet/**", "**/.placet", "**/.placet/", "**/.placet/**":
		return true
	}
	return false
}
