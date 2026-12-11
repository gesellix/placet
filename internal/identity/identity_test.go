package identity

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const pass = "correct horse battery"

func TestGenerateLoadRoundTrip(t *testing.T) {
	p := PathsFor(filepath.Join(t.TempDir(), "sub", "identity.age"))
	id, err := Generate(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id.Recipient().String(), "age1pq1") {
		t.Fatalf("not a post-quantum recipient: %s", id.Recipient())
	}

	loaded, err := Load(p, pass)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.String() != id.String() {
		t.Fatal("loaded identity differs")
	}

	rcpt, err := LoadRecipient(p)
	if err != nil {
		t.Fatal(err)
	}
	if rcpt.String() != id.Recipient().String() {
		t.Fatal("recipient file differs")
	}

	raw, err := os.ReadFile(p.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "AGE-SECRET-KEY") {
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
