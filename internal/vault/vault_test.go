package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/signing"
)

func newIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newSigner(t *testing.T, login string) Signer {
	t.Helper()
	k, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return Signer{Login: login, Key: k}
}

// keys is a Verifier from signers.
type keys map[string]*signing.PublicKey

func (k keys) SigningKey(login string) (*signing.PublicKey, bool) {
	p, ok := k[login]
	return p, ok
}

func verifierOf(signers ...Signer) keys {
	k := keys{}
	for _, s := range signers {
		k[s.Login] = s.Key.Public()
	}
	return k
}

func TestPutGetList(t *testing.T) {
	v := New(filepath.Join(t.TempDir(), "vault"))
	alice, bob := newIdentity(t), newIdentity(t)
	rcpts := []age.Recipient{alice.Recipient(), bob.Recipient()}
	s := newSigner(t, "alice")
	ver := verifierOf(s)

	names, err := v.List()
	if err != nil || len(names) != 0 {
		t.Fatalf("empty vault: %v %v", names, err)
	}

	value := []byte("line one\nline two\n\x00binary")
	if err := v.Put("pgp-key", value, rcpts, s); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("central.token", []byte("t"), rcpts, s); err != nil {
		t.Fatal(err)
	}

	for _, id := range []*age.HybridIdentity{alice, bob} {
		got, err := v.Get("pgp-key", id, ver)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Value, value) || got.Signer != "alice" || got.Version != 2 {
			t.Fatalf("got %+v", got)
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
	if bytes.Contains(raw, []byte("line one")) || bytes.Contains(raw, []byte("alice")) {
		t.Fatal("plaintext in the vault file")
	}
	if !bytes.Contains(raw, []byte("mlkem768x25519")) {
		t.Fatal("expected a post-quantum stanza")
	}
}

func TestPutNeedsSigner(t *testing.T) {
	v := New(t.TempDir())
	r := []age.Recipient{newIdentity(t).Recipient()}
	for _, s := range []Signer{{}, {Login: "alice"}, {Login: "a b", Key: newSigner(t, "x").Key}} {
		if err := v.Put("s", []byte("x"), r, s); err == nil {
			t.Errorf("wrote with signer %+v", s)
		}
	}
}

// writeRaw encrypts a hand-made plaintext, as an attacker with write access
// to the repository could.
func writeRaw(t *testing.T, dir, name, plain string, to *age.HybridIdentity) {
	t.Helper()
	var enc bytes.Buffer
	w, _ := age.Encrypt(&enc, to.Recipient())
	_, _ = w.Write([]byte(plain))
	_ = w.Close()
	if err := os.WriteFile(filepath.Join(dir, name+".age"), enc.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGetRefusesUnauthenticated(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	id := newIdentity(t)
	alice, mallory := newSigner(t, "alice"), newSigner(t, "mallory")
	ver := verifierOf(alice)

	// Format 1: no signature at all.
	writeRaw(t, dir, "v1", "release-it-secret 1\nname: v1\n\nx", id)
	if _, err := v.Get("v1", id, ver); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("format 1: got %v", err)
	}

	// Signed by someone who is not a maintainer.
	if err := v.Put("m", []byte("x"), []age.Recipient{id.Recipient()}, mallory); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("m", id, ver); err == nil || !strings.Contains(err.Error(), "not a maintainer") {
		t.Fatalf("foreign signer: got %v", err)
	}

	// Claims to be alice, signed with another key.
	if err := v.Put("forged", []byte("x"), []age.Recipient{id.Recipient()}, Signer{Login: "alice", Key: mallory.Key}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("forged", id, ver); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("forged: got %v", err)
	}

	// A valid entry with a changed value: re-encrypt alice's header and
	// signature with another value.
	if err := v.Put("real", []byte("good"), []age.Recipient{id.Recipient()}, alice); err != nil {
		t.Fatal(err)
	}
	e, err := v.Get("real", id, ver)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, dir, "real", "release-it-secret 2\nname: real\nsigner: alice\nsignature: "+
		base64.RawURLEncoding.EncodeToString(e.signature)+"\n\nbad!", id)
	if _, err := v.Get("real", id, ver); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("changed value: got %v", err)
	}
}

func TestGetWithForeignIdentity(t *testing.T) {
	v := New(t.TempDir())
	s := newSigner(t, "alice")
	if err := v.Put("s", []byte("x"), []age.Recipient{newIdentity(t).Recipient()}, s); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("s", newIdentity(t), verifierOf(s)); err == nil || !strings.Contains(err.Error(), "not encrypted to your key") {
		t.Fatalf("got %v", err)
	}
}

func TestRenamedFileIsRejected(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	id := newIdentity(t)
	s := newSigner(t, "alice")
	if err := v.Put("real", []byte("x"), []age.Recipient{id.Recipient()}, s); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "real.age"), filepath.Join(dir, "other.age")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("other", id, verifierOf(s)); err == nil || !strings.Contains(err.Error(), "renamed") {
		t.Fatalf("got %v", err)
	}
}

func TestNewerFormatIsRejected(t *testing.T) {
	dir := t.TempDir()
	id := newIdentity(t)
	writeRaw(t, dir, "s", "release-it-secret 3\nname: s\n\nx", id)
	if _, err := New(dir).Get("s", id, keys{}); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("got %v", err)
	}
}

func TestMalformedEntries(t *testing.T) {
	dir := t.TempDir()
	id := newIdentity(t)
	cases := map[string]string{
		"no signer":     "release-it-secret 2\nname: s\nsignature: AAAA\n\nx",
		"no signature":  "release-it-secret 2\nname: s\nsigner: alice\n\nx",
		"bad base64":    "release-it-secret 2\nname: s\nsigner: alice\nsignature: !!\n\nx",
		"no blank line": "release-it-secret 2\nname: s\nsigner: alice\nsignature: AAAA\nx",
		"not ours":      "something else\n",
	}
	for label, plain := range cases {
		writeRaw(t, dir, "s", plain, id)
		if _, err := New(dir).Get("s", id, keys{}); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}

func TestRekey(t *testing.T) {
	v := New(t.TempDir())
	alice, bob, carol := newIdentity(t), newIdentity(t), newIdentity(t)
	sa, sb := newSigner(t, "alice"), newSigner(t, "bob")
	if err := v.Put("a", []byte("1"), []age.Recipient{alice.Recipient(), bob.Recipient()}, sb); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("b", []byte("2"), []age.Recipient{alice.Recipient(), bob.Recipient()}, sa); err != nil {
		t.Fatal(err)
	}

	// Remove bob, add carol: verify against the old list, sign as alice.
	names, err := v.Rekey(alice, []age.Recipient{alice.Recipient(), carol.Recipient()},
		RekeyOptions{Verifier: verifierOf(sa, sb), Signer: sa})
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 {
		t.Fatalf("rekeyed %v", names)
	}
	after := verifierOf(sa)
	if got, err := v.Get("a", carol, after); err != nil || string(got.Value) != "1" || got.Signer != "alice" {
		t.Fatalf("carol: %+v %v", got, err)
	}
	if _, err := v.Get("a", bob, after); err == nil {
		t.Fatal("bob can still decrypt")
	}
}

func TestRekeyRefusesForgedEntries(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	id := newIdentity(t)
	sa := newSigner(t, "alice")
	if err := v.Put("a", []byte("1"), []age.Recipient{id.Recipient()}, sa); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("m", []byte("x"), []age.Recipient{id.Recipient()}, newSigner(t, "mallory")); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "a.age"))
	vouched := false
	_, err := v.Rekey(id, []age.Recipient{id.Recipient()}, RekeyOptions{
		Verifier: verifierOf(sa), Signer: sa,
		Vouch: func([]string) (bool, error) { vouched = true; return true, nil },
	})
	if err == nil || vouched {
		t.Fatalf("rekeyed a forged entry (vouch asked: %v): %v", vouched, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "a.age"))
	if !bytes.Equal(before, after) {
		t.Fatal("a was rewritten although rekey failed")
	}
}

func TestRekeyMigratesUnsignedEntries(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	id := newIdentity(t)
	sa := newSigner(t, "alice")
	writeRaw(t, dir, "old", "release-it-secret 1\nname: old\n\nvalue", id)
	if err := v.Put("new", []byte("n"), []age.Recipient{id.Recipient()}, sa); err != nil {
		t.Fatal(err)
	}
	opts := RekeyOptions{Verifier: verifierOf(sa), Signer: sa}
	rcpts := []age.Recipient{id.Recipient()}

	// Without a vouch function, and when the maintainer declines, nothing
	// changes.
	if _, err := v.Rekey(id, rcpts, opts); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("no vouch: %v", err)
	}
	var asked []string
	opts.Vouch = func(n []string) (bool, error) { asked = n; return false, nil }
	if _, err := v.Rekey(id, rcpts, opts); err == nil {
		t.Fatal("declined, but rekeyed")
	}
	if strings.Join(asked, ",") != "old" {
		t.Fatalf("asked about %v", asked)
	}
	if _, err := v.Get("old", id, opts.Verifier); !errors.Is(err, ErrUnsigned) {
		t.Fatal("old changed although declined")
	}

	opts.Vouch = func([]string) (bool, error) { return true, nil }
	if _, err := v.Rekey(id, rcpts, opts); err != nil {
		t.Fatal(err)
	}
	e, err := v.Get("old", id, opts.Verifier)
	if err != nil || string(e.Value) != "value" || e.Signer != "alice" || e.Version != 2 {
		t.Fatalf("migrated: %+v %v", e, err)
	}
}

func TestRekeyLeavesVaultUnchangedWhenASecretIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	v := New(dir)
	alice, bob := newIdentity(t), newIdentity(t)
	s := newSigner(t, "alice")
	if err := v.Put("a", []byte("1"), []age.Recipient{alice.Recipient()}, s); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("b", []byte("2"), []age.Recipient{bob.Recipient()}, s); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "a.age"))
	if _, err := v.Rekey(alice, []age.Recipient{alice.Recipient()}, RekeyOptions{Verifier: verifierOf(s), Signer: s}); err == nil {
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
	if err := v.Put("s", []byte("x"), []age.Recipient{newIdentity(t).Recipient()}, newSigner(t, "alice")); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove("s"); err != nil {
		t.Fatal(err)
	}
	if err := v.Remove("s"); err == nil {
		t.Fatal("removed twice")
	}
}
