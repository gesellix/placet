package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gesellix/release-it/internal/identity"
)

type fixedPrompter struct{ answers []string }

func (p *fixedPrompter) ReadSecret(string) (string, error) {
	if len(p.answers) == 0 {
		return "", errors.New("unexpected prompt")
	}
	a := p.answers[0]
	p.answers = p.answers[1:]
	return a, nil
}

func (p *fixedPrompter) Confirm(string) (bool, error) {
	return false, errors.New("unexpected confirmation")
}

type fakeGitHub struct {
	login string
	roles map[string]string
}

func (f fakeGitHub) CurrentLogin() (string, error) { return f.login, nil }
func (f fakeGitHub) Role(_, login string) (string, error) {
	if r, ok := f.roles[login]; ok {
		return r, nil
	}
	return "none", nil
}

// user is one maintainer with their own identity and working directory.
type user struct {
	t        *testing.T
	paths    identity.Paths
	repo     string
	prompter *fixedPrompter
	gh       fakeGitHub
}

const pass = "correct horse battery"

func newUser(t *testing.T, login, repo string) *user {
	t.Helper()
	u := &user{
		t:        t,
		paths:    identity.PathsFor(filepath.Join(t.TempDir(), login, "identity.age")),
		repo:     repo,
		prompter: &fixedPrompter{},
		gh:       fakeGitHub{login: login, roles: map[string]string{}},
	}
	return u
}

func (u *user) run(stdin string, args ...string) (string, error) {
	u.t.Helper()
	var out bytes.Buffer
	env := &Env{
		Stdin:    strings.NewReader(stdin),
		Stdout:   &out,
		Stderr:   &out,
		Prompter: u.prompter,
		GitHub:   func() (GitHub, error) { return u.gh, nil },
		Identity: func() (identity.Paths, error) { return u.paths, nil },
		Getwd:    func() (string, error) { return u.repo, nil },
	}
	cmd := NewRootCommand(env)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func (u *user) mustRun(stdin string, args ...string) string {
	u.t.Helper()
	out, err := u.run(stdin, args...)
	if err != nil {
		u.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

func (u *user) answer(a ...string) { u.prompter.answers = append(u.prompter.answers, a...) }

func (u *user) recipient() string {
	return strings.TrimSpace(u.mustRun("", "recipient"))
}

func TestMaintainerLifecycle(t *testing.T) {
	repo := t.TempDir()
	alice := newUser(t, "alice", repo)
	bob := newUser(t, "bob", filepath.Join(repo)) // same checkout, own identity

	alice.answer(pass, pass)
	out := alice.mustRun("", "keygen")
	if !strings.Contains(out, "age1pq1") {
		t.Fatalf("keygen output: %s", out)
	}
	bob.answer(pass, pass)
	bob.mustRun("", "keygen")

	alice.mustRun("", "init")
	if _, err := alice.run("", "init"); err == nil {
		t.Fatal("second init succeeded")
	}

	// Adding a secret needs no passphrase.
	alice.mustRun("s3cret value", "vault", "add", "central.token")
	if _, err := alice.run("other", "vault", "add", "central.token"); err == nil {
		t.Fatal("overwrote without --replace")
	}

	// Run from a subdirectory: the project is found by walking up.
	sub := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	alice.repo = sub
	if got := alice.mustRun("", "vault", "list"); got != "central.token\n" {
		t.Fatalf("list: %q", got)
	}
	alice.repo = repo

	// Bob cannot decrypt yet.
	bob.answer(pass)
	if _, err := bob.run("", "vault", "verify"); err == nil {
		t.Fatal("bob decrypted before being added")
	}

	// Alice adds bob: needs her passphrase for the rekey.
	alice.answer(pass)
	out = alice.mustRun("", "maintainers", "add", "bob", bob.recipient())
	if !strings.Contains(out, "Re-encrypted 1 secret(s)") {
		t.Fatalf("add output: %s", out)
	}
	bob.answer(pass)
	if out = bob.mustRun("", "vault", "verify"); !strings.Contains(out, "central.token: ok (12 bytes)") {
		t.Fatalf("verify: %s", out)
	}

	// Bob removes alice.
	bob.answer(pass)
	out = bob.mustRun("", "maintainers", "remove", "alice")
	if !strings.Contains(out, "rotate") {
		t.Fatalf("remove output lacks the rotation warning: %s", out)
	}
	alice.answer(pass)
	if _, err := alice.run("", "vault", "verify"); err == nil {
		t.Fatal("alice still decrypts after removal")
	}
	if got := alice.mustRun("", "maintainers", "list"); !strings.HasPrefix(got, "bob age1pq1") {
		t.Fatalf("list: %q", got)
	}

	// The last maintainer cannot be removed.
	if _, err := bob.run("", "maintainers", "remove", "bob"); err == nil {
		t.Fatal("removed the last maintainer")
	}
}

func TestMaintainersAddRejectsClassicalKeys(t *testing.T) {
	repo := t.TempDir()
	alice := newUser(t, "alice", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init", "--login", "alice")
	for _, key := range []string{
		"age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", // X25519
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA",
	} {
		if _, err := alice.run("", "maintainers", "add", "bob", key); err == nil {
			t.Errorf("accepted %q", key)
		}
	}
}

func TestMaintainersAddWithEmptyVaultNeedsNoPassphrase(t *testing.T) {
	repo := t.TempDir()
	alice, bob := newUser(t, "alice", repo), newUser(t, "bob", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	bob.answer(pass, pass)
	bob.mustRun("", "keygen")
	alice.mustRun("", "init")
	// No answers queued: a prompt would fail the command.
	alice.mustRun("", "maintainers", "add", "bob", bob.recipient())
}

func TestMaintainersCheck(t *testing.T) {
	repo := t.TempDir()
	alice, bob := newUser(t, "alice", repo), newUser(t, "bob", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	bob.answer(pass, pass)
	bob.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.mustRun("", "maintainers", "add", "bob", bob.recipient())

	alice.gh.roles["alice"] = "admin"
	alice.gh.roles["bob"] = "write"
	out, err := alice.run("", "maintainers", "check", "--repo", "o/r")
	if err == nil || !strings.Contains(out, "bob: write (not maintain or admin)") {
		t.Fatalf("got %v\n%s", err, out)
	}
	alice.gh.roles["bob"] = "maintain"
	alice.mustRun("", "maintainers", "check", "--repo", "o/r")
}

func TestCommandsOutsideAProject(t *testing.T) {
	u := newUser(t, "alice", t.TempDir())
	if _, err := u.run("", "vault", "list"); err == nil || !strings.Contains(err.Error(), "release-it init") {
		t.Fatalf("got %v", err)
	}
}
