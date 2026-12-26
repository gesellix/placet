package localvault

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestJoinCommandRoundTrip(t *testing.T) {
	args := []string{
		"tool", "", "a b", `q"uote`, `it's`, `both " and '`, `C:\dir\x`, `ends\`, `a\"b`, "$HOME", "#x", "a\tb", "ü",
		"~", "~/x", "~/My Secrets/x", `~\x`, "a~b", "[x]", "k: v", "@db.kdbx",
	}
	for _, posix := range []bool{true, false} {
		line, err := joinCommand(args, posix)
		if err != nil {
			t.Fatal(err)
		}
		got, tilde, err := splitCommand(line, posix)
		if err != nil || !reflect.DeepEqual(got, args) {
			t.Fatalf("posix %v: %q\ngot  %q\nwant %q (%v)", posix, line, got, args, err)
		}
		for i, a := range args {
			if tilde[i] != strings.HasPrefix(a, "~") {
				t.Errorf("posix %v: tilde of %q is %v", posix, a, tilde[i])
			}
		}
	}
	for _, bad := range []string{"a\nb", "a\rb", "\xff"} {
		if _, err := joinCommand([]string{"tool", bad}, true); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

const editable = `# mine
format: 1

[vault one]   
type:       command
passphrase: Master password
secret a:   tool a   # not a comment
# about b
secret  b:  tool b

# about two
[vault two]
type: command
secret c: tool c`

func TestEditKeepsEverythingElse(t *testing.T) {
	for _, c := range []struct {
		name     string
		add      Addition
		old, new string // the replacement that turns editable into the result
		want     Change // only the flags
	}{
		{"into the first vault", Addition{Vault: "one", Name: "x", Args: []string{"t", "a b"}},
			"secret  b:  tool b\n", "secret  b:  tool b\nsecret x: t \"a b\"\n", Change{}},
		{"same prompt", Addition{Vault: "one", Name: "x", Args: []string{"t"}, Passphrase: "Master password"},
			"secret  b:  tool b\n", "secret  b:  tool b\nsecret x: t\n", Change{}},
		{"into the last vault", Addition{Vault: "two", Name: "x", Args: []string{"t"}},
			"tool c\n", "tool c\nsecret x: t\n", Change{}},
		{"replace", Addition{Vault: "one", Name: "b", Args: []string{"t"}, Replace: true},
			"secret  b:  tool b\n", "secret b: t\n", Change{Replaced: true}},
		{"new vault", Addition{Vault: "three", Name: "x", Args: []string{"t"}, Passphrase: "PW: of three", Create: true},
			"tool c\n", "tool c\n\n[vault three]\ntype: command\npassphrase: PW: of three\nsecret x: t\n", Change{NewVault: true}},
	} {
		want := strings.Replace(editable+"\n", c.old, c.new, 1)
		got, err := edit([]byte(editable), c.add)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(got.new) != want || got.NewVault != c.want.NewVault || got.Replaced != c.want.Replaced {
			t.Errorf("%s: new vault %v, replaced %v\n%s", c.name, got.NewVault, got.Replaced, got.new)
		}
		if got.Entry.Vault.Name != c.add.Vault || !reflect.DeepEqual(got.Entry.Secret.Args, c.add.Args) {
			t.Errorf("%s: entry %+v", c.name, got.Entry)
		}
		crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
		got, err = edit([]byte(crlf(editable)), c.add)
		if err != nil || string(got.new) != crlf(want) {
			t.Errorf("%s with CRLF: %v", c.name, err)
		}
	}
}

func TestEditRefuses(t *testing.T) {
	ok := Addition{Vault: "one", Name: "x", Args: []string{"t"}}
	for _, c := range []struct {
		name, file, want string
		change           func(*Addition)
	}{
		{"existing", editable, "--replace", func(a *Addition) { a.Name = "a" }},
		{"in another vault", editable, "one vault only", func(a *Addition) { a.Name = "c"; a.Replace = true }},
		{"other prompt", editable, "another passphrase prompt", func(a *Addition) { a.Passphrase = "Other" }},
		{"prompt with a line break", editable, "one line", func(a *Addition) { a.Vault, a.Passphrase = "new", "a\nb" }},
		{"unknown vault", editable, `no local vault "on", only one, two`, func(a *Addition) { a.Vault = "on" }},
		{"no vaults yet", "", "none yet", func(*Addition) {}},
		{"secret name", editable, "invalid secret name", func(a *Addition) { a.Name = "X" }},
		{"vault name", editable, "invalid vault name", func(a *Addition) { a.Vault = "x]" }},
		{"no command", editable, "needs a command", func(a *Addition) { a.Args = nil }},
		{"too long", editable, "cannot be written", func(a *Addition) { a.Args = []string{strings.Repeat("x", 70000)} }},
		{"broken file", "format: 1\n[vault one]\n", "type is missing", func(*Addition) {}},
		{"newer format", "format: 99\n", "update placet", func(*Addition) {}},
	} {
		a := ok
		c.change(&a)
		if _, err := edit([]byte(c.file), a); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestWriteCreatesAndFollowsLinks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "o", "r", "vaults")
	add := func(path, name string) {
		t.Helper()
		c, err := Prepare(path, Addition{Vault: "v", Name: name, Args: []string{"t"}, Create: true})
		if err == nil {
			err = c.Write()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Prepare(path, Addition{Vault: "v", Name: "a", Args: []string{"t"}, Create: true}); err != nil {
		t.Fatal(err)
	}
	assertMissing(t, filepath.Dir(path)) // Prepare writes nothing
	add(path, "a")
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "format: 1\n\n[vault v]\ntype: command\nsecret a: t\n" {
		t.Fatalf("%v\n%s", err, b)
	}
	if runtime.GOOS == "windows" {
		return // modes and links differ
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	add(link, "b")
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced")
	}
	s, err := Load(path)
	if err != nil || len(s.Names()) != 2 {
		t.Fatalf("%v %v", s.Names(), err)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s exists (%v)", path, err)
	}
}

func TestWriteRefusesAFileChangedInTheMeantime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vaults")
	if err := os.WriteFile(path, []byte(editable), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Prepare(path, Addition{Vault: "one", Name: "x", Args: []string{"t"}})
	if err != nil {
		t.Fatal(err)
	}
	changed := editable + "\nsecret d: tool d\n"
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Write(); err == nil || !strings.Contains(err.Error(), "in the meantime") {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != changed {
		t.Fatalf("overwritten:\n%s", b)
	}
}
