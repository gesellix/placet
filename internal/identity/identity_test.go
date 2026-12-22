package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
)

const pass = "correct horse battery"

func TestMain(m *testing.M) {
	UseFastKDFForTests()
	os.Exit(m.Run())
}

// TestDefaultWorkFactor checks that identities are encrypted with age's
// default scrypt work factor unless a test lowers it.
func TestDefaultWorkFactor(t *testing.T) {
	workFactor = 0
	t.Cleanup(func() { workFactor = FastWorkFactor })
	p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
	if _, err := Generate(p, pass); err != nil {
		t.Fatal(err)
	}
	if got := scryptLogN(t, p.Identity); got != 18 {
		t.Errorf("work factor 2^%d, want age's default 2^18", got)
	}
}

// scryptLogN reads the work factor from the scrypt stanza of an age file.
func scryptLogN(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 4 && f[0] == "->" && f[1] == "scrypt" {
			n, err := strconv.Atoi(f[3])
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatal("no scrypt stanza")
	return 0
}

func TestGenerateLoadRoundTrip(t *testing.T) {
	p := PathsFor(filepath.Join(t.TempDir(), "sub", "identity.age"))
	id, err := Generate(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id.Age.Recipient().String(), "age1pq1") {
		t.Fatalf("not a post-quantum recipient: %s", id.Age.Recipient())
	}
	if id.Signing == nil {
		t.Fatal("no signing key")
	}

	loaded, err := Load(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Age.String() != id.Age.String() || loaded.Signing.String() != id.Signing.String() {
		t.Fatal("loaded identity differs")
	}

	pub, err := LoadPublic(p)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Recipient.String() != id.Age.Recipient().String() || !pub.Signing.Equal(id.Signing.Public()) {
		t.Fatal("public key file differs")
	}

	raw, err := os.ReadFile(p.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "AGE-SECRET-KEY") || strings.Contains(string(raw), "PLACET-SIG-SECRET") {
		t.Fatal("identity file holds the key in plaintext")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p.Identity)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("identity mode %v, want 0600", fi.Mode().Perm())
		}
	}
}

func TestLoadWrongPassphrase(t *testing.T) {
	p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
	if _, err := Generate(p, pass); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, "wrong passphrase!"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestGenerateRefusesToOverwrite(t *testing.T) {
	p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
	if _, err := Generate(p, pass); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p.Identity)
	if _, err := Generate(p, pass); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
	after, _ := os.ReadFile(p.Identity)
	if string(before) != string(after) {
		t.Fatal("identity was overwritten")
	}
}

func TestGenerateShortPassphrase(t *testing.T) {
	p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
	if _, err := Generate(p, "short"); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Stat(p.Identity); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("identity written despite the error")
	}
}

func TestDefaultPathsFromEnv(t *testing.T) {
	t.Setenv(EnvPath, "/x/y/id.age")
	p, err := DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	if p.Identity != "/x/y/id.age" || p.Recipient != "/x/y/id.pub" {
		t.Fatalf("got %+v", p)
	}
}

// writeV1 writes an identity as placet wrote it in format 1: comments
// and the age key, no header line, a one-line public key file.
func writeV1(t *testing.T, p Paths) *age.HybridIdentity {
	t.Helper()
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sr, _ := age.NewScryptRecipient(pass)
	sr.SetWorkFactor(FastWorkFactor)
	var enc bytes.Buffer
	w, _ := age.Encrypt(&enc, sr)
	_, _ = w.Write([]byte("# created: 2026-12-01T00:00:00Z\n# public key: " + a.Recipient().String() + "\n" + a.String() + "\n"))
	_ = w.Close()
	if err := os.WriteFile(p.Identity, enc.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Recipient, []byte(a.Recipient().String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestUpgrade(t *testing.T) {
	p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
	a := writeV1(t, p)

	v1, err := Load(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if v1.Signing != nil || v1.Age.String() != a.String() {
		t.Fatal("version 1 not read as such")
	}
	pub, err := LoadPublic(p)
	if err != nil || pub.Signing != nil {
		t.Fatalf("version 1 public key: %+v %v", pub, err)
	}
	if _, err := Upgrade(p, "wrong passphrase!"); err == nil {
		t.Fatal("upgraded with a wrong passphrase")
	}

	up, err := Upgrade(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if up.Age.String() != a.String() || up.Signing == nil {
		t.Fatal("upgrade changed the age key or added no signing key")
	}
	loaded, err := Load(p, pass)
	if err != nil || loaded.Signing == nil || loaded.Signing.String() != up.Signing.String() {
		t.Fatalf("upgraded identity does not load: %v", err)
	}
	pub, err = LoadPublic(p)
	if err != nil || !pub.Signing.Equal(up.Signing.Public()) || pub.Recipient.String() != a.Recipient().String() {
		t.Fatalf("upgraded public key: %v", err)
	}
	for _, f := range []string{p.Identity + ".v1", p.Recipient + ".v1"} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("no copy of the old identity: %v", err)
		}
	}
	if old, err := Load(PathsFor(p.Identity+".v1"), pass); err != nil || old.Age.String() != a.String() {
		t.Fatalf("copy of the old identity unreadable: %v", err)
	}
	if _, err := Upgrade(p, pass); !errors.Is(err, ErrCurrent) {
		t.Fatalf("second upgrade: %v", err)
	}
}

func TestParseIdentityErrors(t *testing.T) {
	a, _ := age.GenerateHybridIdentity()
	cases := map[string]string{
		"empty":          "# nothing\n",
		"newer":          "placet-identity 3\n" + a.String() + "\n",
		"bad version":    "placet-identity x\n" + a.String() + "\n",
		"v2 without sig": "placet-identity 2\n" + a.String() + "\n",
		"sig in v1":      a.String() + "\nPLACET-SIG-SECRET-1:AAAA\n",
		"two age keys":   a.String() + "\n" + a.String() + "\n",
		"not an age key": "hello\n",
	}
	for name, in := range cases {
		if _, err := parseIdentity(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An upgrade that stopped halfway is finished by running it again.
func TestUpgradeResumes(t *testing.T) {
	t.Run("public keys not written", func(t *testing.T) {
		p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
		writeV1(t, p)
		old, err := os.ReadFile(p.Recipient)
		if err != nil {
			t.Fatal(err)
		}
		up, err := Upgrade(p, pass)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Recipient, old, 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := Upgrade(p, pass)
		if err != nil || again.Signing.String() != up.Signing.String() {
			t.Fatalf("resume: %v", err)
		}
		if pub, err := LoadPublic(p); err != nil || pub.Signing == nil || !pub.Signing.Equal(up.Signing.Public()) {
			t.Fatalf("public keys after resuming: %+v %v", pub, err)
		}
		if _, err := Upgrade(p, pass); !errors.Is(err, ErrCurrent) {
			t.Fatalf("third run: %v", err)
		}
	})
	t.Run("one copy made", func(t *testing.T) {
		p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
		writeV1(t, p)
		old, err := os.ReadFile(p.Identity)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Identity+".v1", old, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Upgrade(p, pass); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another copy is kept", func(t *testing.T) {
		p := PathsFor(filepath.Join(t.TempDir(), "identity.age"))
		writeV1(t, p)
		if err := os.WriteFile(p.Identity+".v1", []byte("something else"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Upgrade(p, pass); err == nil {
			t.Fatal("overwrote another copy")
		}
	})
}
