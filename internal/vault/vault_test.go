package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/signing"
)

// testRepo is the repository the test vaults belong to.
const testRepo = "owner/repo"

func newIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newSigner(t *testing.T, login string) signing.Signer {
	t.Helper()
	k, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return signing.Signer{Login: login, Key: k}
}

// keys is a Verifier from signers.
type keys map[string]*signing.PublicKey

func (k keys) SigningKey(login string) (*signing.PublicKey, bool) {
	p, ok := k[login]
	return p, ok
}

func verifierOf(signers ...signing.Signer) keys {
	k := keys{}
	for _, s := range signers {
		k[s.Login] = s.Key.Public()
	}
	return k
}

func TestPutGetList(t *testing.T) {
	v := New(filepath.Join(t.TempDir(), "vault"), testRepo)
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
		if !bytes.Equal(got.Value, value) || got.Signer != "alice" || got.Version != 3 || got.Repo != testRepo {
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
	v := New(t.TempDir(), testRepo)
	r := []age.Recipient{newIdentity(t).Recipient()}
	for _, s := range []signing.Signer{{}, {Login: "alice"}, {Login: "a b", Key: newSigner(t, "x").Key}} {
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
	v := New(dir, testRepo)
	id := newIdentity(t)
	alice, mallory := newSigner(t, "alice"), newSigner(t, "mallory")
	ver := verifierOf(alice)

	// Format 1: no signature at all.
	writeRaw(t, dir, "v1", "placet-secret 1\nname: v1\n\nx", id)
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
	if err := v.Put("forged", []byte("x"), []age.Recipient{id.Recipient()}, signing.Signer{Login: "alice", Key: mallory.Key}); err != nil {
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
	writeRaw(t, dir, "real", "placet-secret 3\nname: real\nrepository: owner/repo\nsigner: alice\nsignature: "+
		base64.RawURLEncoding.EncodeToString(e.signature)+"\n\nbad!", id)
	if _, err := v.Get("real", id, ver); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("changed value: got %v", err)
	}
}

func TestGetWithForeignIdentity(t *testing.T) {
	v := New(t.TempDir(), testRepo)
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
	v := New(dir, testRepo)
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
	writeRaw(t, dir, "s", "placet-secret 4\nname: s\n\nx", id)
	if _, err := New(dir, testRepo).Get("s", id, keys{}); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("got %v", err)
	}
}

func TestMalformedEntries(t *testing.T) {
	dir := t.TempDir()
	id := newIdentity(t)
	cases := map[string]string{
		"no signer":     "placet-secret 2\nname: s\nsignature: AAAA\n\nx",
		"no signature":  "placet-secret 2\nname: s\nsigner: alice\n\nx",
		"bad base64":    "placet-secret 2\nname: s\nsigner: alice\nsignature: !!\n\nx",
		"no blank line": "placet-secret 2\nname: s\nsigner: alice\nsignature: AAAA\nx",
		"no repository": "placet-secret 3\nname: s\nsigner: alice\nsignature: AAAA\n\nx",
		"v3 no signer":  "placet-secret 3\nname: s\nrepository: owner/repo\nsignature: AAAA\n\nx",
		"v3 no blank":   "placet-secret 3\nname: s\nrepository: owner/repo\nsigner: alice\nsignature: AAAA\nx",
		"not ours":      "something else\n",
	}
	for label, plain := range cases {
		writeRaw(t, dir, "s", plain, id)
		if _, err := New(dir, testRepo).Get("s", id, keys{}); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}

func TestRekey(t *testing.T) {
	v := New(t.TempDir(), testRepo)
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
	v := New(dir, testRepo)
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
		Vouch: func([]Unverified) (bool, error) { vouched = true; return true, nil },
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
	v := New(dir, testRepo)
	id := newIdentity(t)
	sa := newSigner(t, "alice")
	writeRaw(t, dir, "old", "placet-secret 1\nname: old\n\nvalue", id)
	if err := v.Put("new", []byte("n"), []age.Recipient{id.Recipient()}, sa); err != nil {
		t.Fatal(err)
	}
	opts := RekeyOptions{Verifier: verifierOf(sa), Signer: sa}
	rcpts := []age.Recipient{id.Recipient()}

	// Without a vouch function, and when the maintainer declines, nothing
	// changes.
	if _, err := v.Rekey(id, rcpts, opts); err == nil || !strings.Contains(err.Error(), "old") {
		t.Fatalf("no vouch: %v", err)
	}
	var asked []Unverified
	opts.Vouch = func(u []Unverified) (bool, error) { asked = u; return false, nil }
	if _, err := v.Rekey(id, rcpts, opts); err == nil {
		t.Fatal("declined, but rekeyed")
	}
	if len(asked) != 1 || asked[0] != (Unverified{Name: "old"}) {
		t.Fatalf("asked about %+v", asked)
	}
	if _, err := v.Get("old", id, opts.Verifier); !errors.Is(err, ErrUnsigned) {
		t.Fatal("old changed although declined")
	}

	opts.Vouch = func([]Unverified) (bool, error) { return true, nil }
	if _, err := v.Rekey(id, rcpts, opts); err != nil {
		t.Fatal(err)
	}
	e, err := v.Get("old", id, opts.Verifier)
	if err != nil || string(e.Value) != "value" || e.Signer != "alice" || e.Version != 3 || e.Repo != testRepo {
		t.Fatalf("migrated: %+v %v", e, err)
	}
}

func TestRekeyLeavesVaultUnchangedWhenASecretIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	v := New(dir, testRepo)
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
	v := New(t.TempDir(), testRepo)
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

func TestPutNeedsRepository(t *testing.T) {
	r := []age.Recipient{newIdentity(t).Recipient()}
	s := newSigner(t, "alice")
	for _, repo := range []string{"", "owner", "owner/", "/repo", "a/b/c", "owner/re po", "owner/repo\nsigner: x"} {
		if err := New(t.TempDir(), repo).Put("s", []byte("x"), r, s); err == nil {
			t.Errorf("wrote for repository %q", repo)
		}
	}
}

// The attack this format prevents: a maintainer of two repositories, with
// one identity, has an entry of repository A that someone copies into
// repository B under the same name. B must refuse it.
func TestEntryCopiedFromAnotherRepositoryIsRefused(t *testing.T) {
	id := newIdentity(t)
	alice := newSigner(t, "alice")
	a := New(filepath.Join(t.TempDir(), "a"), "owner/critical")
	b := New(filepath.Join(t.TempDir(), "b"), "owner/other")
	if err := a.Put("keystore", []byte("A's value"), []age.Recipient{id.Recipient()}, alice); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(a.path("keystore"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(b.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.path("keystore"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = b.Get("keystore", id, verifierOf(alice))
	if !errors.Is(err, ErrOtherRepository) || !strings.Contains(err.Error(), "owner/critical, not owner/other") {
		t.Fatalf("copied entry: got %v", err)
	}

	// Rekey does not bind it to B silently: it asks, naming A.
	var asked []Unverified
	_, err = b.Rekey(id, []age.Recipient{id.Recipient()}, RekeyOptions{
		Verifier: verifierOf(alice), Signer: alice,
		Vouch: func(u []Unverified) (bool, error) { asked = u; return false, nil },
	})
	if err == nil || len(asked) != 1 || asked[0] != (Unverified{Name: "keystore", Signer: "alice", Repo: "owner/critical"}) {
		t.Fatalf("rekey of a copied entry: asked %+v, %v", asked, err)
	}
}

func TestRepositoryComparesWithoutCase(t *testing.T) {
	id := newIdentity(t)
	s := newSigner(t, "alice")
	dir := t.TempDir()
	if err := New(dir, "Owner/Repo").Put("s", []byte("x"), []age.Recipient{id.Recipient()}, s); err != nil {
		t.Fatal(err)
	}
	e, err := New(dir, "owner/repo").Get("s", id, verifierOf(s))
	if err != nil || e.Repo != "Owner/Repo" {
		t.Fatalf("got %+v %v", e, err)
	}
}

// writeV2 writes a format 2 entry, signed but not bound to a repository, as
// placet before format 3 wrote it.
func writeV2(t *testing.T, dir, name string, value []byte, signer signing.Signer, to *age.HybridIdentity) {
	t.Helper()
	sig, err := signer.Key.Sign(signContext, signedText(2, name, "", signer.Login, value))
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, dir, name, fmt.Sprintf("placet-secret 2\nname: %s\nsigner: %s\nsignature: %s\n\n%s",
		name, signer.Login, base64.RawURLEncoding.EncodeToString(sig), value), to)
}

func TestFormat2IsRefusedUntilRekeyed(t *testing.T) {
	dir := t.TempDir()
	v := New(dir, testRepo)
	id := newIdentity(t)
	alice := newSigner(t, "alice")
	writeV2(t, dir, "old", []byte("value"), alice, id)
	if _, err := v.Get("old", id, verifierOf(alice)); !errors.Is(err, ErrUnbound) {
		t.Fatalf("format 2: got %v", err)
	}

	// A format 2 entry with a bad signature is refused before anyone is
	// asked to vouch.
	writeV2(t, dir, "forged", []byte("value"), signing.Signer{Login: "alice", Key: newSigner(t, "mallory").Key}, id)
	vouched := false
	opts := RekeyOptions{
		Verifier: verifierOf(alice), Signer: alice,
		Vouch: func([]Unverified) (bool, error) { vouched = true; return true, nil },
	}
	if _, err := v.Rekey(id, []age.Recipient{id.Recipient()}, opts); err == nil || vouched {
		t.Fatalf("forged format 2 entry: vouch asked %v, %v", vouched, err)
	}
	if err := v.Remove("forged"); err != nil {
		t.Fatal(err)
	}

	var asked []Unverified
	opts.Vouch = func(u []Unverified) (bool, error) { asked = u; return true, nil }
	if _, err := v.Rekey(id, []age.Recipient{id.Recipient()}, opts); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != (Unverified{Name: "old", Signer: "alice"}) {
		t.Fatalf("asked about %+v", asked)
	}
	e, err := v.Get("old", id, verifierOf(alice))
	if err != nil || string(e.Value) != "value" || e.Version != 3 || e.Repo != testRepo {
		t.Fatalf("migrated: %+v %v", e, err)
	}
}

func TestRekeyRebindsAfterRename(t *testing.T) {
	dir := t.TempDir()
	id := newIdentity(t)
	alice := newSigner(t, "alice")
	if err := New(dir, "owner/old-name").Put("s", []byte("x"), []age.Recipient{id.Recipient()}, alice); err != nil {
		t.Fatal(err)
	}
	renamed := New(dir, "owner/new-name")
	if _, err := renamed.Get("s", id, verifierOf(alice)); !errors.Is(err, ErrOtherRepository) {
		t.Fatalf("before rekey: %v", err)
	}
	if _, err := renamed.Rekey(id, []age.Recipient{id.Recipient()}, RekeyOptions{
		Verifier: verifierOf(alice), Signer: alice,
		Vouch: func([]Unverified) (bool, error) { return true, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if e, err := renamed.Get("s", id, verifierOf(alice)); err != nil || e.Repo != "owner/new-name" {
		t.Fatalf("after rekey: %+v %v", e, err)
	}
}
