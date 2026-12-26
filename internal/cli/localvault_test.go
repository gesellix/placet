package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/localvault/fakecmd"
)

// localUser is a maintainer with a project, a vault entry and a local
// vaults file.
func localUser(t *testing.T, vaultsFile string, repoSecrets ...string) (*user, string) {
	t.Helper()
	exe, log := fakecmd.Setup(t)
	u := newUser(t, "alice", t.TempDir())
	u.answer(pass, pass)
	u.mustRun("", "keygen")
	u.mustRun("", "init")
	for _, n := range repoSecrets {
		u.answer(pass)
		u.mustRun("repo value", "vault", "add", n)
	}
	path := filepath.Join(t.TempDir(), "vaults")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(vaultsFile, "{exe}", exe)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(localvault.EnvPath, path)
	return u, log
}

const cliVaults = `format: 1
[vault kdbx]
type: command
passphrase: Master password
secret local-text: {exe} pass pw "local value"
secret local-bin: {exe} pass pw "x"
[vault plain]
type: command
secret plain-bin: {exe} hex 0001ff
`

func TestVaultListShowsSources(t *testing.T) {
	u, log := localUser(t, cliVaults, "repo-secret")
	out := u.mustRun("", "vault", "list")
	want := `local-bin  (local vault kdbx)
local-text  (local vault kdbx)
plain-bin  (local vault plain)
repo-secret  (repository vault)
`
	if out != want {
		t.Fatalf("list:\n%s", out)
	}
	if len(fakecmd.Calls(t, log)) != 0 || len(u.prompter.answers) != 0 {
		t.Fatal("list ran a command or asked for a passphrase")
	}
}

func TestVaultListWithoutLocalFileIsUnchanged(t *testing.T) {
	u, _ := localUser(t, cliVaults, "repo-secret")
	t.Setenv(localvault.EnvPath, filepath.Join(t.TempDir(), "missing"))
	if out := u.mustRun("", "vault", "list"); out != "repo-secret\n" {
		t.Fatalf("list: %q", out)
	}
}

func TestVaultVerifyRunsCommandsAndPrintsOnlySizes(t *testing.T) {
	u, log := localUser(t, cliVaults, "repo-secret")
	u.answer(pass, "pw") // identity, then the vault passphrase
	out := u.mustRun("", "vault", "verify")
	for _, want := range []string{
		"repo-secret: ok (10 bytes, signed by alice)",
		"local-text: ok (11 bytes, local vault kdbx)",
		"local-bin: ok (1 bytes, local vault kdbx)",
		"plain-bin: ok (3 bytes, local vault plain)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "local value") || strings.Contains(out, "repo value") {
		t.Fatalf("a value was printed:\n%s", out)
	}
	if len(fakecmd.Calls(t, log)) != 3 || len(u.prompter.answers) != 0 {
		t.Fatalf("calls %v, unused answers %v", fakecmd.Calls(t, log), u.prompter.answers)
	}
}

func TestVaultVerifyOnlyLocalNeedsNoIdentity(t *testing.T) {
	u, _ := localUser(t, "format: 1\n[vault plain]\ntype: command\nsecret a: {exe} text abc\n")
	// No answers: asking for the identity passphrase would fail.
	if out := u.mustRun("", "vault", "verify"); !strings.Contains(out, "a: ok (3 bytes, local vault plain)") {
		t.Fatalf("verify:\n%s", out)
	}
}

func TestVaultVerifyReportsConflictAndFailure(t *testing.T) {
	u, _ := localUser(t, `format: 1
[vault a]
type: command
secret repo-secret: {exe} text x
secret broken: {exe} fail
secret fine: {exe} text y
`, "repo-secret")
	out, err := u.run("", "vault", "verify")
	if err == nil {
		t.Fatal("verify succeeded")
	}
	for _, want := range []string{
		"repo-secret: conflict, it is in repository vault, local vault a",
		"fake failure: no such entry", // the command's stderr
		"broken: secret broken of vault a",
		"fine: ok (1 bytes, local vault a)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "LEAKED") {
		t.Fatal("stdout of a failing command was printed")
	}
}

func TestLocalVaultsFileErrorsAreReported(t *testing.T) {
	u, _ := localUser(t, "format: 1\n[vault a]\ntype: command\nsecret x: cmd\ncolour: red\n")
	_, err := u.run("", "vault", "list")
	if err == nil || !strings.Contains(err.Error(), "line 5: unknown setting") {
		t.Fatalf("%v", err)
	}
}

func TestVaultAddFromLocalVault(t *testing.T) {
	u, _ := localUser(t, cliVaults)
	// The vault passphrase, then the identity passphrase for signing.
	u.answer("pw", pass)
	out := u.mustRun("", "vault", "add", "local-text", "--from", "kdbx")
	if !strings.Contains(out, "Stored local-text (11 bytes)") || !strings.Contains(out, "Remove local-text from [vault kdbx]") {
		t.Fatalf("add:\n%s", out)
	}
	// The name is now in both vaults: verify reports the conflict.
	u.answer("pw")
	out, err := u.run("", "vault", "verify")
	if err == nil || !strings.Contains(out, "local-text: conflict") {
		t.Fatalf("verify: %v\n%s", err, out)
	}
	for _, args := range [][]string{
		{"vault", "add", "nope", "--from", "kdbx"},
		{"vault", "add", "local-text", "--from", "missing"},
		{"vault", "add", "plain-bin", "--from", "kdbx"},
		{"vault", "add", "plain-bin", "--from", "plain", "--file", "x"},
	} {
		if _, err := u.run("", args...); err == nil {
			t.Fatalf("%v succeeded", args)
		}
	}
}

// An unknown repository skips local vaults. That stays silent for users
// without any, and says how local vaults are found for users who have some.
func TestUnknownRepositoryHintsOnlyWhenLocalVaultsExist(t *testing.T) {
	cfg := t.TempDir()
	t.Setenv("HOME", cfg)
	t.Setenv("XDG_CONFIG_HOME", cfg)
	t.Setenv("AppData", cfg)
	t.Setenv(localvault.EnvPath, "")
	u := newUserWithoutOrigin(t, "alice", t.TempDir())
	u.answer(pass, pass)
	u.mustRun("", "keygen")
	u.mustRun("", "init")
	u.answer(pass)
	u.mustRun("repo value", "vault", "add", "--repo", "o/r", "repo-secret")

	if out := u.mustRun("", "vault", "list"); out != "repo-secret\n" {
		t.Fatalf("without local vaults the output is unchanged, got %q", out)
	}

	dir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "placet", "repos", "o", "r"), 0o700); err != nil {
		t.Fatal(err)
	}
	out := u.mustRun("", "vault", "list")
	for _, want := range []string{"repo-secret\n", "Local vaults were not looked up", "--repo owner/name", localvault.EnvPath} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestVaultAddToLocalVault(t *testing.T) {
	u, log := localUser(t, cliVaults, "repo-secret")
	exe, err := os.Executable() // the fake command
	if err != nil {
		t.Fatal(err)
	}

	add := func(answers []string, args ...string) string {
		t.Helper()
		u.answer(answers...)
		out := u.mustRun("", append([]string{"vault", "add"}, args...)...)
		if len(u.prompter.answers) != 0 {
			t.Fatalf("unused answers %v", u.prompter.answers)
		}
		return out
	}
	out := add([]string{"pw"}, "one", "--to", "kdbx", "--", exe, "pass", "pw", "two  words")
	if !strings.Contains(out, "Added one in local vault kdbx (its command printed 10 bytes)") || strings.Contains(out, "Created") {
		t.Fatalf("add:\n%s", out)
	}
	if strings.Contains(out, "two  words") {
		t.Fatalf("the value was printed:\n%s", out)
	}
	out = add([]string{"pw2"}, "two", "--to", "fresh", "--create", "--passphrase-prompt", "Master password of fresh", "--", exe, "pass", "pw2", "--flag")
	if !strings.Contains(out, "Created local vault fresh.") {
		t.Fatalf("add:\n%s", out)
	}
	out = add(nil, "plain-bin", "--to", "plain", "--replace", "--", exe, "text", "12345")
	if !strings.Contains(out, "Replaced plain-bin") {
		t.Fatalf("add:\n%s", out)
	}
	u.answer(pass, "pw", "pw2")
	out = u.mustRun("", "vault", "verify")
	for _, want := range []string{"one: ok (10 bytes, local vault kdbx)", "two: ok (6 bytes, local vault fresh)", "plain-bin: ok (5 bytes"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}

	calls := len(fakecmd.Calls(t, log))
	out = add(nil, "later", "--to", "kdbx", "--no-verify", "--", exe, "fail")
	if !strings.Contains(out, "not checked") || len(fakecmd.Calls(t, log)) != calls {
		t.Fatalf("--no-verify:\n%s", out)
	}
	out = add(nil, "three", "--to", "plain", "--no-verify", "--", "placet-no-such-program")
	if !strings.Contains(out, "was not found as a program") {
		t.Fatalf("no note:\n%s", out)
	}
	for want, args := range map[string][]string{
		"repository vault":               {"repo-secret", "--to", "plain", "--", "x"},
		"--replace":                      {"one", "--to", "kdbx", "--", "x"},
		"--to needs the name":            {"four", "--to", "plain"},
		"needs --to <local vault>":       {"four", "--", "x"},
		"--to excludes":                  {"four", "--to", "plain", "--file", "f", "--", "x"},
		"--to is empty":                  {"four", "--to", "", "--", "x"},
		"--passphrase-prompt needs --to": {"four", "--passphrase-prompt", "p"},
		"--create needs --to":            {"four", "--create"},
		"--no-verify needs --to":         {"four", "--no-verify"},
	} {
		if _, err := u.run("", append([]string{"vault", "add"}, args...)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// An entry that does not work is not added: the wrong passphrase (a command
// for another database than the vault's), a failing or silent command, an
// unknown vault, or a missing program.
func TestVaultAddToLocalVaultRefusesWhatDoesNotWork(t *testing.T) {
	u, log := localUser(t, cliVaults)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := os.Getenv(localvault.EnvPath)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, want string
		answers    []string
		runs       int
		args       []string
	}{
		{"other database", "nothing was added", []string{"pw"}, 1, []string{"kdbx", "--", exe, "pass", "other", "v"}},
		{"failing", "nothing was added", nil, 1, []string{"plain", "--", exe, "fail"}},
		{"empty", "printed nothing", nil, 1, []string{"plain", "--", exe, "text", ""}},
		{"unknown vault", "only kdbx, plain", nil, 0, []string{"kdbx2", "--", exe, "text", "v"}},
		{"missing program", "was not found as a program", nil, 0, []string{"kdbx", "--", "placet-no-such-program"}},
	} {
		calls := len(fakecmd.Calls(t, log))
		u.answer(c.answers...)
		out, err := u.run("", append([]string{"vault", "add", "new", "--to"}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if strings.Contains(out, "LEAKED") || len(u.prompter.answers) != 0 || len(fakecmd.Calls(t, log))-calls != c.runs {
			t.Errorf("%s: unused answers %v, output:\n%s", c.name, u.prompter.answers, out)
		}
		if after, _ := os.ReadFile(path); string(after) != string(before) {
			t.Errorf("%s: the file changed:\n%s", c.name, after)
		}
	}
}

// Reading skips local vaults when the repository is unknown; adding to one
// has to fail instead.
func TestVaultAddToLocalVaultNeedsARepository(t *testing.T) {
	t.Setenv(localvault.EnvPath, "")
	u := newUserWithoutOrigin(t, "alice", t.TempDir())
	u.answer(pass, pass)
	u.mustRun("", "keygen")
	u.mustRun("", "init")
	if _, err := u.run("", "vault", "add", "a", "--to", "v", "--", "x"); err == nil || !strings.Contains(err.Error(), "--repo owner/name") {
		t.Fatalf("%v", err)
	}
}
