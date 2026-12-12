package localvault_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/localvault/fakecmd"
)

func TestMain(m *testing.M) {
	fakecmd.Serve()
	os.Exit(m.Run())
}

func parse(t *testing.T, text string) *localvault.Set {
	t.Helper()
	s, err := localvault.Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParse(t *testing.T) {
	s := parse(t, `# my vaults
format: 1

[vault release-kdbx]
type:       command
passphrase: Master password of release.kdbx
secret android-keystore:          pwdmgr get --entry "Android keystore" --attachment release.jks
secret android-keystore-password: pwdmgr get --field password

[vault plain]
type: command
secret token: echo 'a b' "c d"
`)
	vs := s.Vaults()
	if len(vs) != 2 || vs[0].Name != "release-kdbx" || vs[0].Passphrase != "Master password of release.kdbx" || vs[1].Passphrase != "" {
		t.Fatalf("%+v", vs)
	}
	got := vs[0].Secrets[0].Args
	want := []string{"pwdmgr", "get", "--entry", "Android keystore", "--attachment", "release.jks"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("args %q", got)
	}
	if got := vs[1].Secrets[0].Args; !reflect.DeepEqual(got, []string{"echo", "a b", "c d"}) {
		t.Fatalf("args %q", got)
	}
	if !reflect.DeepEqual(s.Names(), []string{"android-keystore", "android-keystore-password", "token"}) {
		t.Fatalf("names %v", s.Names())
	}
	if e := s.Find("token"); len(e) != 1 || e[0].Vault.Name != "plain" {
		t.Fatalf("find %+v", e)
	}
}

func TestParseErrors(t *testing.T) {
	const ok = "format: 1\n[vault a]\ntype: command\nsecret x: cmd\n"
	for name, c := range map[string]struct{ text, want string }{
		"empty":         {"", "no format line"},
		"no format":     {"[vault a]\n", "format"},
		"newer format":  {"format: 2\n", "newer"},
		"no vaults":     {"format: 1\n", "no vaults"},
		"setting first": {"format: 1\ntype: command\n", "must follow"},
		"bad header":    {"format: 1\n[a]\n", "[vault <name>]"},
		"bad vault":     {"format: 1\n[vault A]\n", "invalid vault name"},
		"dup vault":     {ok + "[vault a]\n", "defined twice"},
		"no type":       {"format: 1\n[vault a]\nsecret x: cmd\n", "type is missing"},
		"bad type":      {"format: 1\n[vault a]\ntype: file\n", "unknown vault type"},
		"no secrets":    {"format: 1\n[vault a]\ntype: command\n", "no secrets"},
		"unknown key":   {ok + "colour: red\n", "unknown setting"},
		"bad secret":    {"format: 1\n[vault a]\ntype: command\nsecret Bad_Name: cmd\n", "invalid secret name"},
		"dup secret":    {ok + "secret x: other\n", "defined twice"},
		"no command":    {"format: 1\n[vault a]\ntype: command\nsecret x:\n", "needs a command"},
		"open quote":    {"format: 1\n[vault a]\ntype: command\nsecret x: cmd \"a\n", "unterminated"},
		"dup pass":      {ok + "passphrase: a\npassphrase: b\n", "twice"},
		"no colon":      {ok + "secret y\n", "key: value"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := localvault.Parse(strings.NewReader(c.text))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestPathFor(t *testing.T) {
	t.Setenv(localvault.EnvPath, "")
	t.Setenv("XDG_CONFIG_HOME", "/cfg")
	t.Setenv("HOME", "/home/x")
	p, err := localvault.PathFor(github.Repo{Owner: "Acme", Name: "App"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(filepath.ToSlash(p), "placet/repos/acme/app/vaults") {
		t.Fatalf("path %s", p)
	}
	if _, err := localvault.PathFor(github.Repo{Owner: "..", Name: "x"}); err == nil {
		t.Fatal("accepted ..")
	}
	t.Setenv(localvault.EnvPath, "/elsewhere/vaults")
	if p, _ := localvault.PathFor(github.Repo{}); p != "/elsewhere/vaults" {
		t.Fatalf("override %s", p)
	}
}

// vaults builds a set from a fake-command file; lines use {exe}.
func vaults(t *testing.T, text string) (*localvault.Set, string) {
	t.Helper()
	exe, log := fakecmd.Setup(t)
	return parse(t, strings.ReplaceAll(text, "{exe}", exe)), log
}

func getAll(t *testing.T, r *localvault.Runner, s *localvault.Set, name string) ([]byte, error) {
	t.Helper()
	e := s.Find(name)
	if len(e) != 1 {
		t.Fatalf("find %s: %d", name, len(e))
	}
	return r.Get(context.Background(), e[0].Vault, e[0].Secret)
}

func TestRunnerValues(t *testing.T) {
	s, _ := vaults(t, `format: 1
[vault plain]
type: command
secret text: {exe} text "hello world\n"
secret bin: {exe} hex 00ff00fe0a
secret empty: {exe} text ""
`)
	var errOut bytes.Buffer
	r := &localvault.Runner{Stderr: &errOut}
	defer r.Close()
	// "\n" in double quotes stays a backslash and an n.
	if v, err := getAll(t, r, s, "text"); err != nil || string(v) != `hello world\n` {
		t.Fatalf("%q %v", v, err)
	}
	if v, err := getAll(t, r, s, "bin"); err != nil || !bytes.Equal(v, []byte{0, 0xff, 0, 0xfe, '\n'}) {
		t.Fatalf("%v %v", v, err)
	}
	if v, err := getAll(t, r, s, "empty"); err != nil || len(v) != 0 {
		t.Fatalf("%v %v", v, err)
	}
}

func TestRunnerFailureShowsStderrNotStdout(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\nsecret bad: {exe} fail\n")
	var errOut bytes.Buffer
	r := &localvault.Runner{Stderr: &errOut}
	v, err := getAll(t, r, s, "bad")
	if err == nil || v != nil {
		t.Fatalf("%q %v", v, err)
	}
	if !strings.Contains(errOut.String(), "fake failure") {
		t.Fatalf("stderr not shown: %q", errOut.String())
	}
	if strings.Contains(err.Error(), "LEAKED") || strings.Contains(errOut.String(), "LEAKED") {
		t.Fatal("stdout leaked")
	}
}

func TestRunnerMissingCommand(t *testing.T) {
	s := parse(t, "format: 1\n[vault v]\ntype: command\nsecret x: /nonexistent/placet-test-cmd\n")
	r := &localvault.Runner{Stderr: &bytes.Buffer{}}
	if _, err := getAll(t, r, s, "x"); err == nil {
		t.Fatal("no error")
	}
}

func TestRunnerTooLarge(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\nsecret big: {exe} big 5000000\nsecret fit: {exe} big 100\n")
	r := &localvault.Runner{Stderr: &bytes.Buffer{}, MaxSize: 1000}
	_, err := getAll(t, r, s, "big")
	if err == nil || !strings.Contains(err.Error(), "more than 1000 bytes") {
		t.Fatalf("%v", err)
	}
	if v, err := getAll(t, r, s, "fit"); err != nil || len(v) != 100 {
		t.Fatalf("%d %v", len(v), err)
	}
}

func TestRunnerPassphraseOncePerVault(t *testing.T) {
	s, log := vaults(t, `format: 1
[vault one]
type: command
passphrase: First
secret a: {exe} pass pw1 va
secret b: {exe} pass pw1 vb
[vault two]
type: command
passphrase: Second
secret c: {exe} pass pw2 vc
[vault three]
type: command
passphrase: Never asked
secret d: {exe} pass pw3 vd
`)
	asked := map[string]int{}
	r := &localvault.Runner{
		Stderr: &bytes.Buffer{},
		Prompt: func(p string) ([]byte, error) {
			asked[p]++
			return []byte(map[string]string{"First: ": "pw1", "Second: ": "pw2"}[p]), nil
		},
	}
	for _, c := range []struct{ name, want string }{{"a", "va"}, {"b", "vb"}, {"c", "vc"}, {"a", "va"}} {
		if v, err := getAll(t, r, s, c.name); err != nil || string(v) != c.want {
			t.Fatalf("%s: %q %v", c.name, v, err)
		}
	}
	if !reflect.DeepEqual(asked, map[string]int{"First: ": 1, "Second: ": 1}) {
		t.Fatalf("asked %v", asked)
	}
	if len(fakecmd.Calls(t, log)) != 4 {
		t.Fatalf("calls %v", fakecmd.Calls(t, log))
	}
	r.Close()
	// After Close the passphrase is asked for again.
	if _, err := getAll(t, r, s, "a"); err != nil || asked["First: "] != 2 {
		t.Fatalf("%v %v", err, asked)
	}
}

func TestRunnerWrongPassphrase(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\npassphrase: P\nsecret a: {exe} pass right x\n")
	var errOut bytes.Buffer
	r := &localvault.Runner{Stderr: &errOut, Prompt: func(string) ([]byte, error) { return []byte("wrong"), nil }}
	if _, err := getAll(t, r, s, "a"); err == nil {
		t.Fatal("no error")
	}
	if !strings.Contains(errOut.String(), "wrong passphrase") {
		t.Fatalf("stderr %q", errOut.String())
	}
}

func TestRunnerForgetsAWrongPassphrase(t *testing.T) {
	s, _ := vaults(t, `format: 1
[vault v]
type: command
passphrase: P
secret a: {exe} pass right x
secret b: {exe} pass right y
`)
	answers := [][]byte{[]byte("wrong"), []byte("right")}
	asked := 0
	r := &localvault.Runner{Stderr: &bytes.Buffer{}, Prompt: func(string) ([]byte, error) {
		asked++
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}}
	if _, err := getAll(t, r, s, "a"); err == nil {
		t.Fatal("the wrong passphrase was accepted")
	}
	// The next secret of the vault asks again instead of reusing "wrong".
	if v, err := getAll(t, r, s, "b"); err != nil || string(v) != "y" || asked != 2 {
		t.Fatalf("%q %v, asked %d times", v, err, asked)
	}
	// A right passphrase stays remembered.
	if _, err := getAll(t, r, s, "a"); err != nil || asked != 2 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
}

func TestRunnerReadsOutputOfAnySize(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\nsecret a: {exe} big 100000\nsecret b: {exe} big 5000000\n")
	r := &localvault.Runner{Stderr: &bytes.Buffer{}}
	for name, n := range map[string]int{"a": 100000, "b": 5000000} {
		v, err := getAll(t, r, s, name)
		if err != nil || len(v) != n {
			t.Fatalf("%s: %d bytes, %v", name, len(v), err)
		}
	}
}

func TestRunnerPromptError(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\npassphrase: P\nsecret a: {exe} pass x y\n")
	r := &localvault.Runner{Stderr: &bytes.Buffer{}, Prompt: func(string) ([]byte, error) { return nil, errors.New("no terminal") }}
	if _, err := getAll(t, r, s, "a"); err == nil || !strings.Contains(err.Error(), "no terminal") {
		t.Fatalf("%v", err)
	}
}

func TestRunnerWithoutPassphraseInheritsStdin(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\nsecret a: {exe} cat\n")
	r := &localvault.Runner{Stderr: &bytes.Buffer{}, Stdin: strings.NewReader("from the terminal"),
		Prompt: func(string) ([]byte, error) { t.Fatal("asked"); return nil, nil }}
	if v, err := getAll(t, r, s, "a"); err != nil || string(v) != "from the terminal" {
		t.Fatalf("%q %v", v, err)
	}
}

func TestRunnerExpandsLeadingTildeOnly(t *testing.T) {
	home := t.TempDir()
	s, _ := vaults(t, `format: 1
[vault v]
type: command
secret a: {exe} text ~/x
secret b: {exe} text "~/x"
secret c: {exe} text a~/x
secret d: {exe} text ~
`)
	r := &localvault.Runner{Stderr: &bytes.Buffer{}, Home: func() (string, error) { return home, nil }}
	for name, want := range map[string]string{
		"a": filepath.Join(home, "x"),
		"b": "~/x",
		"c": "a~/x",
		"d": home,
	} {
		if v, err := getAll(t, r, s, name); err != nil || string(v) != want {
			t.Fatalf("%s: %q %v, want %q", name, v, err, want)
		}
	}
}

func TestRunnerCanceled(t *testing.T) {
	s, _ := vaults(t, "format: 1\n[vault v]\ntype: command\nsecret a: {exe} text x\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := s.Find("a")[0]
	r := &localvault.Runner{Stderr: &bytes.Buffer{}}
	if _, err := r.Get(ctx, e.Vault, e.Secret); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}
