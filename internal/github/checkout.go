package github

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// RepoFromCheckout finds the GitHub repository of the git checkout that
// contains dir, from the "origin" remote in its git config (or the only
// remote, if there is just one). It reads the files itself and needs no git
// binary.
func RepoFromCheckout(dir string) (Repo, error) {
	cfg, err := gitConfigPath(dir)
	if err != nil {
		return Repo{}, err
	}
	remotes, err := readRemotes(cfg)
	if err != nil {
		return Repo{}, err
	}
	u, ok := remotes["origin"]
	if !ok {
		if len(remotes) != 1 {
			return Repo{}, fmt.Errorf("%s has no remote \"origin\" and %d other remotes", cfg, len(remotes))
		}
		for _, only := range remotes {
			u = only
		}
	}
	return repoFromURL(u)
}

// gitConfigPath walks up from dir to the checkout and returns its config
// file. A ".git" file (worktree, submodule) points at the git directory; a
// worktree's git directory points at the shared one through "commondir".
func gitConfigPath(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for d := abs; ; {
		dotgit := filepath.Join(d, ".git")
		fi, err := os.Stat(dotgit)
		if err == nil {
			gitDir := dotgit
			if !fi.IsDir() {
				if gitDir, err = readGitFile(dotgit); err != nil {
					return "", err
				}
			}
			if common, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
				c := strings.TrimSpace(string(common))
				if !filepath.IsAbs(c) {
					c = filepath.Join(gitDir, c)
				}
				gitDir = c
			}
			return filepath.Join(gitDir, "config"), nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", fmt.Errorf("%s is not in a git checkout", abs)
		}
		d = parent
	}
}

func readGitFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	target, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
	if !ok {
		return "", fmt.Errorf("%s: no gitdir line", path)
	}
	target = strings.TrimSpace(target)
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return target, nil
}

// readRemotes returns the url of every [remote "<name>"] section. It reads
// the subset of the git config syntax that remotes use; includes and
// url.<base>.insteadOf are not followed.
func readRemotes(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	remotes := map[string]string{}
	current := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			current = ""
			header := strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			section, sub, ok := strings.Cut(header, " ")
			if ok && strings.EqualFold(section, "remote") {
				current = strings.Trim(strings.TrimSpace(sub), `"`)
			}
			continue
		}
		if current == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		if _, seen := remotes[current]; !seen { // the first url is the fetch url
			remotes[current] = strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(remotes) == 0 {
		return nil, fmt.Errorf("%s has no remotes", path)
	}
	return remotes, nil
}

// repoFromURL accepts https, ssh and git URLs and the scp-like
// "git@github.com:owner/name.git" form, for github.com only.
func repoFromURL(raw string) (Repo, error) {
	shown := withoutUserinfo(raw)
	var host, p string
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			// Without err: its text repeats parts of the URL, which may be
			// a password.
			return Repo{}, fmt.Errorf("remote url %q does not parse", shown)
		}
		host, p = u.Hostname(), u.Path
	} else {
		h, rest, ok := strings.Cut(raw, ":")
		if !ok {
			return Repo{}, fmt.Errorf("remote url %q is not a GitHub URL", shown)
		}
		if i := strings.LastIndex(h, "@"); i >= 0 {
			h = h[i+1:]
		}
		host, p = h, rest
	}
	switch strings.ToLower(host) {
	case "github.com", "www.github.com", "ssh.github.com":
	default:
		return Repo{}, fmt.Errorf("remote url %q is not on github.com (pass --repo owner/name)", shown)
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	owner, name, ok := strings.Cut(p, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return Repo{}, fmt.Errorf("remote url %q has no owner/name path", shown)
	}
	return Repo{Owner: owner, Name: name}, nil
}

// withoutUserinfo cuts what stands before the host in a remote URL, for
// messages: it may be a token (https://<token>@github.com/...).
func withoutUserinfo(raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		scheme, rest = "", raw
	}
	// Up to the last "@", also beyond a "/": better to cut too much of a
	// malformed URL than to show a part of a password.
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if !ok {
		return rest
	}
	return scheme + "://" + rest
}
