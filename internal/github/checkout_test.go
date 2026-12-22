package github

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const config = `[core]
	bare = false
[remote "upstream"]
	url = https://github.com/someone/else.git
[remote "origin"]
	url = git@github.com:owner/project.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
`

func TestRepoFromCheckout(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "main")
	write(t, filepath.Join(main, ".git", "config"), config)
	sub := filepath.Join(main, "a", "b")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}

	// A linked worktree: .git is a file, the git directory has commondir.
	wt := filepath.Join(root, "wt")
	write(t, filepath.Join(main, ".git", "worktrees", "wt", "commondir"), "../..\n")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+filepath.Join(main, ".git", "worktrees", "wt")+"\n")

	// A submodule: .git is a file with a relative gitdir, no commondir.
	sm := filepath.Join(main, "sm")
	write(t, filepath.Join(main, ".git", "modules", "sm", "config"), "[remote \"origin\"]\n\turl = https://github.com/owner/module\n")
	write(t, filepath.Join(sm, ".git"), "gitdir: ../.git/modules/sm\n")

	for dir, want := range map[string]string{
		main: "owner/project",
		sub:  "owner/project",
		wt:   "owner/project",
		sm:   "owner/module",
	} {
		r, err := RepoFromCheckout(dir)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		if r.String() != want {
			t.Fatalf("%s: got %s, want %s", dir, r, want)
		}
	}

	if _, err := RepoFromCheckout(t.TempDir()); err == nil {
		t.Fatal("found a repository outside a checkout")
	}
}

func TestRepoFromCheckoutRemotes(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, ".git", "config"), "[remote \"fork\"]\n\turl = https://github.com/me/project\n")
	if r, err := RepoFromCheckout(dir); err != nil || r.String() != "me/project" {
		t.Fatalf("only remote: %v %v", r, err)
	}
	write(t, filepath.Join(dir, ".git", "config"), "[remote \"a\"]\n\turl = https://github.com/a/p\n[remote \"b\"]\n\turl = https://github.com/b/p\n")
	if _, err := RepoFromCheckout(dir); err == nil {
		t.Fatal("picked one of two remotes without origin")
	}
}

// A token in a remote URL must not reach the terminal or a log.
func TestRepoFromURLHidesCredentials(t *testing.T) {
	for _, in := range []string{
		"https://user:hunter2@gitlab.com/o/r.git",
		"https://hunter2@github.com/o",
		"https://hunter2@github.com:port/o/r",
		"https://user:hunter2/x@gitlab.com/o/r",
		"user:hunter2@gitlab.com:o/r",
		"hunter2@example.com",
	} {
		_, err := repoFromURL(in)
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("got %v", err)
		}
	}
}

func TestParseRepo(t *testing.T) {
	t.Setenv("GH_HOST", "ghe.example.com")
	for _, in := range []string{"o/r", "github.com/o/r", "https://github.com/o/r"} {
		if r, err := ParseRepo(in); err != nil || r.String() != "o/r" {
			t.Errorf("%s: %v %v", in, r, err)
		}
	}
	for _, in := range []string{"r", "ghe.example.com/o/r", "https://ghe.example.com/o/r"} {
		if r, err := ParseRepo(in); err == nil {
			t.Errorf("%s: accepted as %s", in, r)
		}
	}
}

func TestRepoFromURL(t *testing.T) {
	good := map[string]string{
		"https://github.com/o/r.git":           "o/r",
		"https://github.com/o/r":               "o/r",
		"https://github.com/o/r/":              "o/r",
		"https://user@github.com/o/r.git":      "o/r",
		"git@github.com:o/r.git":               "o/r",
		"github.com:o/r":                       "o/r",
		"ssh://git@github.com/o/r.git":         "o/r",
		"ssh://git@ssh.github.com:443/o/r.git": "o/r",
		"git://github.com/o/r.git":             "o/r",
		"https://github.com/o/r.with.dots.git": "o/r.with.dots",
	}
	for in, want := range good {
		r, err := repoFromURL(in)
		if err != nil || r.String() != want {
			t.Errorf("%s: got %v %v, want %s", in, r, err, want)
		}
	}
	for _, in := range []string{
		"https://gitlab.com/o/r.git",
		"git@example.com:o/r.git",
		"https://github.com/o",
		"https://github.com/o/r/extra",
		"/local/path/repo",
		"../relative",
	} {
		if _, err := repoFromURL(in); err == nil {
			t.Errorf("%s: accepted", in)
		}
	}
}
