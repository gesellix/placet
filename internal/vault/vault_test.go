package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func newIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPutGetList(t *testing.T) {
	v := New(filepath.Join(t.TempDir(), "vault"))
	alice, bob := newIdentity(t), newIdentity(t)
	rcpts := []age.Recipient{alice.Recipient(), bob.Recipient()}

	names, err := v.List()
	if err != nil || len(names) != 0 {
		t.Fatalf("empty vault: %v %v", names, err)
	}

	value := []byte("line one\nline two\n\x00binary")
	if err := v.Put("pgp-key", value, rcpts); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("central.token", []byte("t"), rcpts); err != nil {
		t.Fatal(err)
	}

	for _, id := range []*age.HybridIdentity{alice, bob} {
		got, err := v.Get("pgp-key", id)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, value) {
			t.Fatalf("got %q", got)
		}
	}

	names, err = v.List()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "central.token,pgp-key" {
		t.Fatalf("names %v", names)
	}

	raw, _ := os.ReadFile(filepath.Join(v.Dir, "pgp-key.age"))
	if bytes.Contains(raw, []byte("line one")) {
		t.Fatal("plaintext in the vault file")
	}
	if !bytes.Contains(raw, []byte("mlkem768x25519")) {
		t.Fatal("expected a post-quantum stanza")
	}
}

func TestGetWithForeignIdentity(t *testing.T) {
	v := New(t.TempDir())
	if err := v.Put("s", []byte("x"), []age.Recipient{newIdentity(t).Recipient()}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("s", newIdentity(t)); err == nil || !strings.Contains(err.Error(), "not encrypted to your key") {
		t.Fatalf("got %v", err)
	}
}

func TestRenamedFileIsRejected(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	id := newIdentity(t)
	if err := v.Put("real", []byte("x"), []age.Recipient{id.Recipient()}); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "real.age"), filepath.Join(dir, "other.age")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("other", id); err == nil || !strings.Contains(err.Error(), "renamed") {
		t.Fatalf("got %v", err)
	}
}

func TestNewerFormatIsRejected(t *testing.T) {
	dir := t.TempDir()
	id := newIdentity(t)
	var enc bytes.Buffer
	w, _ := age.Encrypt(&enc, id.Recipient())
	_, _ = w.Write([]byte("release-it-secret 2\nname: s\n\nx"))
	_ = w.Close()
	if err := os.WriteFile(filepath.Join(dir, "s.age"), enc.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir).Get("s", id); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("got %v", err)
	}
}

func TestRekey(t *testing.T) {
	v := New(t.TempDir())
	alice, bob, carol := newIdentity(t), newIdentity(t), newIdentity(t)
	if err := v.Put("a", []byte("1"), []age.Recipient{alice.Recipient(), bob.Recipient()}); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("b", []byte("2"), []age.Recipient{alice.Recipient(), bob.Recipient()}); err != nil {
		t.Fatal(err)
	}

	// Remove bob, add carol.
	names, err := v.Rekey(alice, []age.Recipient{alice.Recipient(), carol.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 {
		t.Fatalf("rekeyed %v", names)
	}
	if got, err := v.Get("b", carol); err != nil || string(got) != "2" {
		t.Fatalf("carol: %q %v", got, err)
	}
	if _, err := v.Get("a", bob); err == nil {
		t.Fatal("bob can still decrypt")
	}
}

func TestRekeyLeavesVaultUnchangedWhenASecretIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	alice, bob := newIdentity(t), newIdentity(t)
	if err := v.Put("a", []byte("1"), []age.Recipient{alice.Recipient()}); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("b", []byte("2"), []age.Recipient{bob.Recipient()}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "a.age"))
	if _, err := v.Rekey(alice, []age.Recipient{alice.Recipient()}); err == nil {
		t.Fatal("expected an error")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "a.age"))
	if !bytes.Equal(before, after) {
		t.Fatal("a was rewritten although rekey failed")
	}
}

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"a", "pgp-key", "central.token", "a_b", "0x"} {
		if err := ValidateName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "A", "-a", ".a", "a/b", "../a", "a b", "x.age", strings.Repeat("a", 65)} {
		if err := ValidateName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRemove(t *testing.T) {
	v := New(t.TempDir())
	if err := v.Put("s", []byte("x"), []age.Recipient{newIdentity(t).Recipient()}); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove("s"); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove("s"); err == nil {
		t.Fatal("removed twice")
	}
}
