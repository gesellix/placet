package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/localvault/fakecmd"
)

type fixedPrompter struct {
	answers  []string
	confirms []bool
	asked    []string
}

func (p *fixedPrompter) ReadSecret(string) ([]byte, error) {
	if len(p.answers) == 0 {
		return nil, errors.New("unexpected prompt")
	}
	a := p.answers[0]
	p.answers = p.answers[1:]
	return []byte(a), nil
}

func (p *fixedPrompter) Confirm(q string) (bool, error) {
	if len(p.confirms) == 0 {
		return false, errors.New("unexpected confirmation")
	}
	p.asked = append(p.asked, q)
	c := p.confirms[0]
	p.confirms = p.confirms[1:]
	return c, nil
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

func TestMain(m *testing.M) {
	fakecmd.Serve()
	identity.UseFastKDFForTests()
	os.Exit(m.Run())
}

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

// keys returns the public keys "placet recipient" prints, as the
// arguments "maintainers add" takes.
func (u *user) keys() []string {
	return strings.Fields(u.mustRun("", "recipient"))
}

func (u *user) addMaintainer(login string, keys []string, flags ...string) string {
	u.t.Helper()
	args := append(append([]string{"maintainers", "add"}, flags...), login)
	return u.mustRun("", append(args, keys...)...)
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

	// Adding a secret signs it: needs the passphrase.
	alice.answer(pass)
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
	out = alice.addMaintainer("bob", bob.keys())
	if !strings.Contains(out, "Re-encrypted 1 secret(s)") {
		t.Fatalf("add output: %s", out)
	}
	bob.answer(pass)
	if out = bob.mustRun("", "vault", "verify"); !strings.Contains(out, "central.token: ok (12 bytes, signed by alice)") {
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
	bob.answer(pass)
	if out = bob.mustRun("", "vault", "verify"); !strings.Contains(out, "signed by bob") {
		t.Fatalf("after removing alice, bob signed the entries: %s", out)
	}
	if got := alice.mustRun("", "maintainers", "list"); !strings.HasPrefix(got, "bob  age1pq1") || !strings.Contains(got, "signing key placet-sig1:") {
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
	alice.addMaintainer("bob", bob.keys())
}

func TestMaintainersCheck(t *testing.T) {
	repo := t.TempDir()
	alice, bob := newUser(t, "alice", repo), newUser(t, "bob", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	bob.answer(pass, pass)
	bob.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.addMaintainer("bob", bob.keys())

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
	if _, err := u.run("", "vault", "list"); err == nil || !strings.Contains(err.Error(), "placet init") {
		t.Fatalf("got %v", err)
	}
}

// writeV1Project writes what an earlier placet left behind: a format 1
// identity, maintainers file and vault entry.
func writeV1Project(t *testing.T, u *user, login string) {
	t.Helper()
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	encrypt := func(plain string, r age.Recipient) []byte {
		var b bytes.Buffer
		w, _ := age.Encrypt(&b, r)
		_, _ = w.Write([]byte(plain))
		_ = w.Close()
		return b.Bytes()
	}
	sr, _ := age.NewScryptRecipient(pass)
	sr.SetWorkFactor(identity.FastWorkFactor)
	write := func(path string, data []byte) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(u.paths.Identity, encrypt("# public key: "+a.Recipient().String()+"\n"+a.String()+"\n", sr))
	write(u.paths.Recipient, []byte(a.Recipient().String()+"\n"))
	write(filepath.Join(u.repo, ConfigDir, "maintainers"), []byte("format 1\n"+login+" "+a.Recipient().String()+"\n"))
	write(filepath.Join(u.repo, ConfigDir, "vault", "token.age"), encrypt("placet-secret 1\nname: token\n\nold value", a.Recipient()))
}

func TestMigrationFromVersion1(t *testing.T) {
	repo := t.TempDir()
	alice := newUser(t, "alice", repo)
	writeV1Project(t, alice, "alice")

	// Before the upgrade: secrets cannot be written or read.
	alice.answer(pass)
	if out, err := alice.run("x", "vault", "add", "new"); err == nil || !strings.Contains(err.Error(), "keygen --upgrade") {
		t.Fatalf("vault add with a version 1 identity: %v\n%s", err, out)
	}
	alice.answer(pass)
	if out, err := alice.run("", "vault", "verify"); err == nil || !strings.Contains(out, "unsigned") {
		t.Fatalf("verify of a version 1 entry: %v\n%s", err, out)
	}

	alice.answer(pass)
	out := alice.mustRun("", "keygen", "--upgrade")
	if !strings.Contains(out, "placet-sig1:") {
		t.Fatalf("upgrade output: %s", out)
	}
	// The age key is unchanged: updating the entry needs no re-encryption
	// and no passphrase.
	out = alice.addMaintainer("alice", alice.keys(), "--replace")
	if strings.Contains(out, "Re-encrypted") {
		t.Fatalf("re-encrypted although the age key did not change: %s", out)
	}

	// Declining to vouch leaves the entry unsigned.
	alice.answer(pass)
	alice.prompter.confirms = []bool{false}
	if _, err := alice.run("", "vault", "rekey"); err == nil {
		t.Fatal("rekey went on although declined")
	}
	if len(alice.prompter.asked) != 1 || !strings.Contains(alice.prompter.asked[0], "Sign them as alice") {
		t.Fatalf("asked %v", alice.prompter.asked)
	}

	alice.answer(pass)
	alice.prompter.confirms = []bool{true}
	out = alice.mustRun("", "vault", "rekey")
	if !strings.Contains(out, "unsigned: token") {
		t.Fatalf("rekey did not list the unsigned entry: %s", out)
	}
	alice.answer(pass)
	if out = alice.mustRun("", "vault", "verify"); !strings.Contains(out, "token: ok (9 bytes, signed by alice)") {
		t.Fatalf("verify after migration: %s", out)
	}
	raw, _ := os.ReadFile(filepath.Join(repo, ConfigDir, "maintainers"))
	if !strings.Contains(string(raw), "format 2") {
		t.Fatal("maintainers file not rewritten as format 2")
	}
}

func TestVaultAddByMaintainerWithoutSigningKeyInList(t *testing.T) {
	repo := t.TempDir()
	alice, bob := newUser(t, "alice", repo), newUser(t, "bob", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	bob.answer(pass, pass)
	bob.mustRun("", "keygen")
	alice.mustRun("", "init")
	// Bob is listed with his age key only.
	alice.addMaintainer("bob", bob.keys()[:1])
	bob.answer(pass)
	if _, err := bob.run("x", "vault", "add", "s"); err == nil || !strings.Contains(err.Error(), "--replace bob") {
		t.Fatalf("got %v", err)
	}
}
