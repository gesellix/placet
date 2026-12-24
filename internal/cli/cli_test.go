package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/localvault/fakecmd"
	"github.com/gesellix/placet/internal/secret"
	"github.com/gesellix/placet/internal/settings"
)

type fixedPrompter struct {
	answers    []string
	confirms   []bool
	asked      []string
	noTerminal bool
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
	if p.noTerminal {
		return false, fmt.Errorf("a confirmation is needed, but there is %w", ErrNoTerminal)
	}
	if len(p.confirms) == 0 {
		return false, errors.New("unexpected confirmation")
	}
	p.asked = append(p.asked, q)
	c := p.confirms[0]
	p.confirms = p.confirms[1:]
	return c, nil
}

type fakeGitHub struct {
	login          string
	roles          map[string]string
	files          map[string]string // path on the default branch
	envs           map[string]bool
	settingsGitHub // for the settings commands; FileAt is the one below
}

type settingsGitHub interface {
	settings.GitHub
	settings.Writer
}

func (f fakeGitHub) FileAt(_ github.Repo, path string) ([]byte, error) {
	if s, ok := f.files[path]; ok {
		return []byte(s), nil
	}
	return nil, github.ErrNotFound
}

func (f fakeGitHub) EnvironmentExists(_ github.Repo, name string) (bool, error) {
	return f.envs[name], nil
}

func (f fakeGitHub) CurrentLogin() (string, error) { return f.login, nil }
func (f fakeGitHub) Role(_ github.Repo, login string) (string, error) {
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
	os.Exit(runIsolated(m))
}

// runIsolated runs the tests with an empty user configuration directory, so
// that the developer's own placet setup (local vaults, for example) cannot
// change what the commands print.
func runIsolated(m *testing.M) int {
	home, err := os.MkdirTemp("", "placet-cli-test-home")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		if err := os.Setenv(k, home); err != nil {
			panic(err)
		}
	}
	if err := os.Unsetenv(localvault.EnvPath); err != nil {
		panic(err)
	}
	return m.Run()
}

// newUser is a maintainer working in the checkout repo, whose origin remote
// is github.com/o/r (written unless the checkout has a git config already).
func newUser(t *testing.T, login, repo string) *user {
	t.Helper()
	cfg := filepath.Join(repo, ".git", "config")
	if _, err := os.Stat(cfg); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(cfg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, []byte("[remote \"origin\"]\n\turl = https://github.com/o/r.git\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return newUserWithoutOrigin(t, login, repo)
}

// newUserWithoutOrigin is a maintainer working in repo, which need not be
// a git checkout.
func newUserWithoutOrigin(t *testing.T, login, repo string) *user {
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

	// Bob removes alice; declining changes nothing.
	bob.prompter.confirms = []bool{false}
	if _, err := bob.run("", "maintainers", "remove", "alice"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("got %v", err)
	}
	bob.answer(pass)
	bob.prompter.confirms = []bool{true}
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
	// A wrong --dir must not look like an empty vault.
	for _, c := range []string{"list", "verify"} {
		if out, err := u.run("", "vault", c, "--dir", t.TempDir()); err == nil || !strings.Contains(err.Error(), "correct --dir") {
			t.Errorf("%s: %v %s", c, err, out)
		}
	}
}

func TestInitInASubdirectory(t *testing.T) {
	root := t.TempDir()
	alice := newUser(t, "alice", root)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	sub := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	alice.repo = sub
	if _, err := alice.run("", "init"); err == nil || !strings.Contains(err.Error(), "pass --dir "+root) {
		t.Fatalf("got %v", err)
	}
	alice.mustRun("", "init", "--dir", root)
	if _, err := alice.run("", "init"); err == nil || !strings.Contains(err.Error(), "set up in "+root+" already") {
		t.Fatalf("got %v", err)
	}
	alice.mustRun("", "init", "--dir", sub)
}

// A missing identity is reported before the secret is typed.
func TestVaultAddChecksTheIdentityFirst(t *testing.T) {
	alice, _, _ := twoMaintainers(t)
	if err := os.Rename(alice.paths.Identity, alice.paths.Identity+".moved"); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := alice.run("", "vault", "add", "x", "--file", missing); err == nil || !strings.Contains(err.Error(), "placet keygen") {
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
	rekeyOut, err := alice.run("", "vault", "rekey")
	if err == nil {
		t.Fatal("rekey went on although declined")
	}
	if !strings.Contains(rekeyOut, "git log --format='%h %an %ad %s' -- .placet/vault/") {
		t.Fatalf("no git log hint: %s", rekeyOut)
	}
	if len(alice.prompter.asked) != 1 || !strings.Contains(alice.prompter.asked[0], "Sign them as alice") {
		t.Fatalf("asked %v", alice.prompter.asked)
	}

	alice.answer(pass)
	alice.prompter.confirms = []bool{true}
	out = alice.mustRun("", "vault", "rekey")
	if !strings.Contains(out, "  token: unsigned") {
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

func TestWrongPassphraseIsAskedAgain(t *testing.T) {
	repo := t.TempDir()
	alice := newUser(t, "alice", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init")

	// Two typos, then the right passphrase: the value read from stdin is
	// not lost.
	alice.answer("typo one, not it", "typo two, not it", pass)
	alice.mustRun("token-value", "vault", "add", "t")
	alice.answer(pass)
	if out := alice.mustRun("", "vault", "verify"); !strings.Contains(out, "t: ok (11 bytes") {
		t.Fatalf("verify: %s", out)
	}

	// Three wrong answers end it.
	alice.answer("wrong 1 wrong 1", "wrong 2 wrong 2", "wrong 3 wrong 3")
	_, err := alice.run("other", "vault", "add", "u")
	if err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
		t.Fatalf("got %v", err)
	}
}

func TestKeygenRefusesBeforeAsking(t *testing.T) {
	alice := newUser(t, "alice", t.TempDir())
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	// No answers queued: asking would fail with "unexpected prompt".
	_, err := alice.run("", "keygen")
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("got %v", err)
	}
}

func TestVaultRemoveAsks(t *testing.T) {
	alice := newUser(t, "alice", t.TempDir())
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.answer(pass)
	alice.mustRun("v", "vault", "add", "t")

	if _, err := alice.run("", "vault", "remove", "missing"); err == nil || !strings.Contains(err.Error(), `no secret "missing"`) {
		t.Fatalf("got %v", err)
	}
	alice.prompter.confirms = []bool{false}
	if _, err := alice.run("", "vault", "remove", "t"); err == nil {
		t.Fatal("removed without confirmation")
	}
	if out := alice.mustRun("", "vault", "list"); !strings.Contains(out, "t") {
		t.Fatalf("list: %s", out)
	}
	if out := alice.mustRun("", "vault", "remove", "--yes", "t"); !strings.Contains(out, "Removed t") {
		t.Fatalf("remove: %s", out)
	}
}

func TestRemovingYourselfExplains(t *testing.T) {
	repo := t.TempDir()
	alice := newUser(t, "alice", repo)
	bob := newUser(t, "bob", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	bob.answer(pass, pass)
	bob.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.answer(pass)
	alice.mustRun("v", "vault", "add", "t")
	alice.answer(pass)
	alice.addMaintainer("bob", bob.keys())

	alice.answer(pass)
	_, err := alice.run("", "maintainers", "remove", "--yes", "alice")
	if err == nil || !strings.Contains(err.Error(), "ask another maintainer to run the removal") {
		t.Fatalf("got %v", err)
	}
}

func TestConfirmWithoutTerminalSuggestsYes(t *testing.T) {
	alice := newUser(t, "alice", t.TempDir())
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.answer(pass)
	alice.mustRun("v", "vault", "add", "t")
	alice.prompter.noTerminal = true
	_, err := alice.run("", "vault", "remove", "t")
	if err == nil || !strings.Contains(err.Error(), "no terminal to ask on (pass --yes)") {
		t.Fatalf("got %v", err)
	}
}

func TestReadTypedSecretAsksTwice(t *testing.T) {
	p := &fixedPrompter{answers: []string{"value", "value"}}
	if v, err := readTypedSecret(p); err != nil || string(v) != "value" {
		t.Fatalf("%q %v", v, err)
	}
	p = &fixedPrompter{answers: []string{"value", "vaule"}}
	if _, err := readTypedSecret(p); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Fatalf("got %v", err)
	}
}

func TestHelpGroupsAndPlainBoolFlags(t *testing.T) {
	alice := newUser(t, "alice", t.TempDir())
	out := alice.mustRun("", "--help")
	for _, want := range []string{"Setting up (each maintainer, once):", "Runner side", "docs/guide.md"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	if out = alice.mustRun("", "vault", "remove", "--help"); strings.Contains(out, "[=true|false]") || !strings.Contains(out, "--yes ") {
		t.Fatalf("help: %s", out)
	}
	// --dir belongs to the repository commands only.
	if _, err := alice.run("", "receive", "wait", "--dir", "x"); err == nil || !strings.Contains(err.Error(), "unknown flag: --dir") {
		t.Fatalf("got %v", err)
	}
	if _, err := alice.run("", "vault", "remove", "--repo", "o/r", "x"); err == nil || !strings.Contains(err.Error(), "unknown flag: --repo") {
		t.Fatalf("got %v", err)
	}
}

func TestListJSONAndCompletion(t *testing.T) {
	repo := t.TempDir()
	alice := newUser(t, "alice", repo)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.answer(pass)
	alice.mustRun("v", "vault", "add", "token")

	var secrets []listedSecret
	if err := json.Unmarshal([]byte(alice.mustRun("", "vault", "list", "--json")), &secrets); err != nil {
		t.Fatal(err)
	}
	if len(secrets) != 1 || secrets[0].Name != "token" || fmt.Sprint(secrets[0].Sources) != "[repository]" {
		t.Fatalf("%+v", secrets)
	}
	var ms []listedMaintainer
	if err := json.Unmarshal([]byte(alice.mustRun("", "maintainers", "list", "--json")), &ms); err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Login != "alice" || !strings.HasPrefix(ms[0].Recipient, "age1pq1") || !strings.HasPrefix(ms[0].Signing, "placet-sig1") {
		t.Fatalf("%+v", ms)
	}

	if out := alice.mustRun("", "__complete", "vault", "remove", ""); !strings.HasPrefix(out, "token\n") {
		t.Fatalf("completion: %q", out)
	}
	if out := alice.mustRun("", "__complete", "maintainers", "remove", ""); !strings.HasPrefix(out, "alice\n") {
		t.Fatalf("completion: %q", out)
	}
}

// A maintainer of two repositories with one identity: an entry copied from
// one vault into the other is refused there, and rekey asks before binding
// it.
func TestEntryCopiedFromAnotherRepository(t *testing.T) {
	checkout := func(origin string) string {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[remote \"origin\"]\n\turl = git@github.com:"+origin+".git\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	a, b := checkout("o/critical"), checkout("o/other")
	alice := newUser(t, "alice", a)
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	alice.mustRun("", "init")
	alice.answer(pass)
	alice.mustRun("A's value", "vault", "add", "keystore")

	inB := newUser(t, "alice", b)
	inB.paths = alice.paths
	inB.mustRun("", "init")
	data, err := os.ReadFile(filepath.Join(a, ConfigDir, "vault", "keystore.age"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(b, ConfigDir, "vault"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b, ConfigDir, "vault", "keystore.age"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	inB.answer(pass)
	out, err := inB.run("", "vault", "verify")
	if err == nil || !strings.Contains(out, "keystore: secret \"keystore\": the secret is bound to another repository: o/critical, not o/other") {
		t.Fatalf("verify in B: %v\n%s", err, out)
	}
	inB.answer(pass)
	inB.prompter.confirms = []bool{false}
	out, err = inB.run("", "vault", "rekey")
	if err == nil || !strings.Contains(out, "keystore: signed by alice for o/critical") {
		t.Fatalf("rekey in B: %v\n%s", err, out)
	}
	if n := len(inB.prompter.asked); n != 1 || !strings.Contains(inB.prompter.asked[0], "Sign them as alice for o/other?") {
		t.Fatalf("asked %v", inB.prompter.asked)
	}
	// Still in A's own vault, it is fine.
	alice.answer(pass)
	if out := alice.mustRun("", "vault", "verify"); !strings.Contains(out, "keystore: ok (9 bytes, signed by alice)") {
		t.Fatalf("verify in A: %s", out)
	}
}

// twoMaintainers is a vault of alice and bob with one secret bob signed.
func twoMaintainers(t *testing.T) (alice, bob *user, list string) {
	t.Helper()
	repo := t.TempDir()
	alice, bob = newUser(t, "alice", repo), newUser(t, "bob", repo)
	for _, u := range []*user{alice, bob} {
		u.answer(pass, pass)
		u.mustRun("", "keygen")
	}
	alice.mustRun("", "init")
	alice.addMaintainer("bob", bob.keys())
	bob.answer(pass)
	if out := bob.mustRun("value", "vault", "add", "s"); !strings.Contains(out, "bound to ") {
		t.Fatalf("vault add does not name the repository: %s", out)
	}
	return alice, bob, filepath.Join(repo, ConfigDir, "maintainers")
}

// The way back from an entry of a former maintainer that
// docs/troubleshooting.md describes.
func TestRecoverAnEntryOfAFormerMaintainer(t *testing.T) {
	alice, _, list := twoMaintainers(t)
	with, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	var without []string
	for _, l := range strings.SplitAfter(string(with), "\n") {
		if !strings.HasPrefix(l, "bob ") {
			without = append(without, l)
		}
	}
	if err := os.WriteFile(list, []byte(strings.Join(without, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	alice.answer(pass)
	if _, err := alice.run("", "vault", "rekey"); err == nil || !strings.Contains(err.Error(), "signed by bob, who is not a maintainer") {
		t.Fatalf("rekey: %v", err)
	}

	if err := os.WriteFile(list, with, 0o600); err != nil {
		t.Fatal(err)
	}
	alice.answer(pass)
	alice.mustRun("", "maintainers", "remove", "bob", "--yes")
	alice.answer(pass)
	if out := alice.mustRun("", "vault", "verify"); !strings.Contains(out, "s: ok (5 bytes, signed by alice)") {
		t.Fatalf("verify: %s", out)
	}
}

// Replacing a signing key re-signs what the old one signed; leaving it out
// is refused.
func TestReplaceASigningKey(t *testing.T) {
	alice, bob, _ := twoMaintainers(t)
	other := newUser(t, "other", t.TempDir())
	other.answer(pass, pass)
	other.mustRun("", "keygen")

	if _, err := alice.run("", "maintainers", "add", "--replace", "bob", bob.keys()[0]); err == nil || !strings.Contains(err.Error(), "bob has a signing key") {
		t.Fatalf("dropped the signing key: %v", err)
	}
	alice.answer(pass)
	out := alice.mustRun("", "maintainers", "add", "--replace", "bob", bob.keys()[0], other.keys()[1])
	if !strings.Contains(out, "Re-encrypted 1 secret(s)") {
		t.Fatalf("not re-signed: %s", out)
	}
	alice.answer(pass)
	if out := alice.mustRun("", "vault", "verify"); !strings.Contains(out, "signed by alice") {
		t.Fatalf("verify: %s", out)
	}
}

// vault add --file stores the file unchanged, and refuses one that is too
// large before storing anything.
func TestVaultAddFile(t *testing.T) {
	alice, _, _ := twoMaintainers(t)
	path := filepath.Join(t.TempDir(), "key.p12")
	if err := os.WriteFile(path, []byte{0, 0xff, '\n'}, 0o600); err != nil {
		t.Fatal(err)
	}
	alice.answer(pass)
	alice.mustRun("", "vault", "add", "key", "--file", path)
	alice.answer(pass)
	if out := alice.mustRun("", "vault", "verify"); !strings.Contains(out, "key: ok (3 bytes, signed by alice)") {
		t.Fatalf("verify: %s", out)
	}

	if err := os.Truncate(path, secret.MaxValueSize+1); err != nil {
		t.Fatal(err)
	}
	alice.answer(pass)
	if out, err := alice.run("", "vault", "add", "big", "--file", path); err == nil {
		t.Fatalf("stored a file that is too large: %s", out)
	}
	if out := alice.mustRun("", "vault", "list"); strings.Contains(out, "big") {
		t.Fatalf("list: %s", out)
	}
}
