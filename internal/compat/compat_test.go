// Package compat checks that this placet reads every file format
// version that was written before (spec-v1.md section 10.3, CLAUDE.md).
//
// testdata/<format>/<version>/ holds files as an earlier placet wrote
// them. They are never rewritten: when a format changes, add a directory for
// the new version and keep the old ones.
//
// To create the fixtures of a new format version, add its generator below
// and run
//
//	go test ./internal/compat -run TestFixtures -update
//
// which writes only files that do not exist yet.
//
// The fixture identity is a test key, committed only in its passphrase
// encrypted form; the passphrase is below and protects nothing.
package compat

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/maintainers"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/signing"
	"github.com/gesellix/placet/internal/vault"
)

var update = flag.Bool("update", false, "write missing fixtures")

// fixturePassphrase protects the fixture identity. Not a secret.
const fixturePassphrase = "fixture passphrase, not a secret"

const fixtureLogin = "fixture-maintainer"

var (
	textSecret   = []byte("fixture text value\nsecond line\n")
	binarySecret = []byte{0x00, 0x01, 0xfe, 0xff, 'b', 'i', 'n'}
	fixtureBind  = delivery.Binding{RunID: "48899800128", RunAttempt: "1", CheckRunID: "150387603668"}
)

const (
	fixtureRepo  = "fixture-owner/fixture-repo"
	fixtureNonce = "fixture-nonce-not-random"
)

// The profile file as written in format 1.
const deliveryV1 = `format: 1

# A release job with all settings.
[android]
workflow:      .github/workflows/release.yml
job:           sign (*)
environment:   release
ref:           refs/tags/v*
secrets:       keystore keystore-password
protected-ref: true

[test]
workflow:    .github/workflows/delivery-test.yml
job:         receive
environment: placet-test
ref:         refs/heads/main refs/heads/delivery-test
secrets:     test-text
secrets:     test-binary
`

// The local vaults file as written in format 1. The commands are examples
// only; no test runs them.
const localVaultsV1 = `format: 1

# A vault with a passphrase, and one without.
[vault release-kdbx]
type:       command
passphrase: Master password of release.kdbx
secret keystore:          pwdmgr get --database ~/Secrets/release.kdbx --entry "Android keystore" --attachment release.jks
secret keystore-password: pwdmgr get --database ~/Secrets/release.kdbx --entry "Android keystore" --field password

[vault plain]
type: command
secret token: printenv 'RELEASE TOKEN' a\ b
`

func td(parts ...string) string {
	return filepath.Join(append([]string{"testdata"}, parts...)...)
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if err == nil {
		return true
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return false
}

// writeMissing writes a fixture unless it exists.
func writeMissing(t *testing.T, path string, data []byte) {
	t.Helper()
	if exists(t, path) {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", path)
}

// fixtureIdentities caches the loaded fixture identities: they are
// encrypted with age's default scrypt work factor, so each load takes
// seconds under the race detector. Each is still decrypted once per run.
var fixtureIdentities sync.Map

// fixtureIdentity loads the fixture identity of a format version. Both
// versions hold the same age key only if they were made so; here they are
// independent keys.
func fixtureIdentity(t *testing.T, version string) *identity.Identity {
	t.Helper()
	if v, ok := fixtureIdentities.Load(version); ok {
		if id, ok := v.(*identity.Identity); ok {
			return id
		}
	}
	id, err := identity.Load(identity.PathsFor(td("identity", version, "identity.age")), fixturePassphrase)
	if err != nil {
		t.Fatalf("load the fixture identity %s: %v", version, err)
	}
	fixtureIdentities.Store(version, id)
	return id
}

// requireFrozen fails when a fixture of a format that moved on is missing:
// the current code cannot write the old version any more.
func requireFrozen(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if !exists(t, p) {
			t.Fatalf("%s is missing; it cannot be regenerated, restore it from git", p)
		}
	}
}

// generateV1 writes the missing fixtures of the formats that are still at
// version 1. Identity, maintainers file and vault entries moved to version 2;
// their version 1 fixtures are frozen.
func generateV1(t *testing.T) {
	t.Helper()
	requireFrozen(t,
		td("identity", "1", "identity.age"), td("identity", "1", "identity.pub"),
		td("maintainers", "1", "maintainers"))
	rcpt := fixtureIdentity(t, "1").Age.Recipient()

	// Vault entries of format 1 are unsigned; the current code no longer
	// writes them, so they are written here by hand. (Regenerated once when
	// the project was renamed from release-it to placet, before it was
	// public.)
	for name, value := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		path := td("vault", "1", "vault", name+".age")
		if exists(t, path) {
			continue
		}
		var buf bytes.Buffer
		w, err := age.Encrypt(&buf, rcpt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(append([]byte("placet-secret 1\nname: "+name+"\n\n"), value...)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		writeMissing(t, path, buf.Bytes())
	}

	writeMissing(t, td("delivery", "1", "delivery"), []byte(deliveryV1))
	writeMissing(t, td("vaults", "1", "vaults"), []byte(localVaultsV1))

	req, err := json.MarshalIndent(delivery.Request{
		Format:    1,
		Recipient: rcpt.String(),
		// Not a real token: the request format only carries it.
		IDToken: "eyJhbGciOiJSUzI1NiJ9.eyJjaGVja19ydW5faWQiOiIxNTAzODc2MDM2NjgifQ.c2lnbmF0dXJl",
		Secrets: []string{"test-text", "test-binary"},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeMissing(t, td("request", "1", delivery.RequestFile), req)

	ack, err := json.Marshal(delivery.Ack{Format: 1, Binding: fixtureBind})
	if err != nil {
		t.Fatal(err)
	}
	writeMissing(t, td("ack", "1", delivery.AckFile), ack)

	if !exists(t, td("payload", "1", "payload.age")) {
		sealed, err := delivery.Seal(delivery.Payload{
			Binding: fixtureBind,
			Secrets: map[string][]byte{"test-text": textSecret, "test-binary": binarySecret},
		}, rcpt.String(), 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		writeMissing(t, td("payload", "1", "payload.age"), sealed)
	}
}

// generateV2 writes the missing format 2 fixtures (identity, maintainers
// file). Vault entries moved to format 3; their format 2 fixtures are
// frozen.
func generateV2(t *testing.T) {
	t.Helper()
	paths := identity.PathsFor(td("identity", "2", "identity.age"))
	if !exists(t, paths.Identity) {
		if err := os.MkdirAll(filepath.Dir(paths.Identity), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := identity.Generate(paths, fixturePassphrase); err != nil {
			t.Fatal(err)
		}
		// Generate writes owner-only; fixtures are ordinary files.
		if err := os.Chmod(paths.Identity, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	id := fixtureIdentity(t, "2")
	l := &maintainers.List{}
	if err := l.Add(maintainers.Maintainer{Login: fixtureLogin, Recipient: id.Age.Recipient(), Signing: id.Signing.Public()}); err != nil {
		t.Fatal(err)
	}
	writeMissing(t, td("maintainers", "2", "maintainers"), l.Marshal())

	req, err := json.MarshalIndent(delivery.Request{
		Format:    2,
		Recipient: id.Age.Recipient().String(),
		// Not a real token: the request format only carries it.
		IDToken: "eyJhbGciOiJSUzI1NiJ9.eyJjaGVja19ydW5faWQiOiIxNTAzODc2MDM2NjgifQ.c2lnbmF0dXJl",
		Secrets: []string{"test-text", "test-binary"},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeMissing(t, td("request", "2", delivery.RequestFile), req)

	ack, err := json.Marshal(delivery.Ack{Format: 2, Binding: fixtureBind, Nonce: fixtureNonce})
	if err != nil {
		t.Fatal(err)
	}
	writeMissing(t, td("ack", "2", delivery.AckFile), ack)

	if !exists(t, td("payload", "2", "payload.age")) {
		sealed, err := delivery.Seal(delivery.Payload{
			Binding:    fixtureBind,
			Secrets:    map[string][]byte{"test-text": textSecret, "test-binary": binarySecret},
			Repository: fixtureRepo,
			Nonce:      fixtureNonce,
		}, id.Age.Recipient().String(), 2, &signing.Signer{Login: fixtureLogin, Key: id.Signing})
		if err != nil {
			t.Fatal(err)
		}
		writeMissing(t, td("payload", "2", "payload.age"), sealed)
	}

	requireFrozen(t, td("vault", "2", "vault", "test-text.age"), td("vault", "2", "vault", "test-binary.age"))
}

// generateV3 writes the missing format 3 fixtures (vault entries bound to
// a repository), with the format 2 identity.
func generateV3(t *testing.T) {
	t.Helper()
	id := fixtureIdentity(t, "2")
	vdir := td("vault", "3", "vault")
	v := vault.New(vdir, fixtureRepo)
	for name, value := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		if !exists(t, filepath.Join(vdir, name+".age")) {
			if err := v.Put(name, value, []age.Recipient{id.Age.Recipient()}, signing.Signer{Login: fixtureLogin, Key: id.Signing}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestMain makes identities written by the tests (the upgrades) cheap to
// encrypt, but not when writing fixtures: those keep age's default work
// factor, like a real identity file.
func TestMain(m *testing.M) {
	flag.Parse()
	if !*update {
		identity.UseFastKDFForTests()
	}
	os.Exit(m.Run())
}

func TestFixtures(t *testing.T) {
	if *update {
		generateV1(t)
		generateV2(t)
		generateV3(t)
	}
	t.Run("identity/1", checkIdentityV1)
	t.Run("identity/2", checkIdentityV2)
	t.Run("maintainers/1", checkMaintainersV1)
	t.Run("maintainers/2", checkMaintainersV2)
	t.Run("vault/1", checkVaultV1)
	t.Run("vault/2", checkVaultV2)
	t.Run("vault/3", checkVaultV3)
	t.Run("delivery/1", checkDeliveryV1)
	t.Run("vaults/1", checkLocalVaultsV1)
	t.Run("request/1", checkRequestV1)
	t.Run("request/2", checkRequestV2)
	t.Run("ack/1", checkAckV1)
	t.Run("ack/2", checkAckV2)
	t.Run("payload/1", checkPayloadV1)
	t.Run("payload/2", checkPayloadV2)
}

// TestEveryFixtureIsChecked fails when a fixture directory has no check,
// so a new format version cannot be added without a test that reads it.
func TestEveryFixtureIsChecked(t *testing.T) {
	// The subtests of TestFixtures, read from this file: the checks are
	// passed to t.Run by name, as the linters want for subtests.
	src, err := os.ReadFile("compat_test.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\tt\.Run\("([a-z]+/[0-9]+)", check`).FindAllSubmatch(src, -1) {
		checked[string(m[1])] = true
	}
	if len(checked) == 0 {
		t.Fatal("found no t.Run calls in TestFixtures")
	}
	dirs, err := filepath.Glob(filepath.Join("testdata", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		rel := filepath.ToSlash(strings.TrimPrefix(d, "testdata"+string(filepath.Separator)))
		if !checked[rel] {
			t.Errorf("testdata/%s has no t.Run in TestFixtures", rel)
		}
		delete(checked, rel)
	}
	for dir := range checked {
		t.Errorf("TestFixtures checks %s, which has no testdata directory", dir)
	}
}

func checkIdentityV1(t *testing.T) {
	paths := identity.PathsFor(td("identity", "1", "identity.age"))
	id := fixtureIdentity(t, "1")
	if id.Signing != nil {
		t.Fatal("a version 1 identity has no signing key")
	}
	pub, err := identity.LoadPublic(paths)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Recipient.String() != id.Age.Recipient().String() || pub.Signing != nil {
		t.Fatal("identity.pub does not belong to identity.age")
	}
	if _, err := identity.Load(paths, "wrong passphrase"); err == nil {
		t.Fatal("loaded with a wrong passphrase")
	}

	// The upgrade keeps the age key and adds a signing key.
	dir := t.TempDir()
	cp := identity.PathsFor(filepath.Join(dir, "identity.age"))
	copyFile(t, paths.Identity, cp.Identity)
	copyFile(t, paths.Recipient, cp.Recipient)
	up, err := identity.Upgrade(cp, fixturePassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if up.Age.String() != id.Age.String() || up.Signing == nil {
		t.Fatal("upgrade changed the age key or added no signing key")
	}
}

func checkIdentityV2(t *testing.T) {
	paths := identity.PathsFor(td("identity", "2", "identity.age"))
	id := fixtureIdentity(t, "2")
	if id.Signing == nil {
		t.Fatal("no signing key")
	}
	pub, err := identity.LoadPublic(paths)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Recipient.String() != id.Age.Recipient().String() || !pub.Signing.Equal(id.Signing.Public()) {
		t.Fatal("identity.pub does not belong to identity.age")
	}
}

func checkMaintainersV1(t *testing.T) {
	l, err := maintainers.Load(td("maintainers", "1", "maintainers"))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := l.Find(fixtureLogin)
	if !ok || len(l.Entries()) != 1 || m.Signing != nil {
		t.Fatalf("entries %+v", l.Entries())
	}
	if m.Recipient.String() != fixtureIdentity(t, "1").Age.Recipient().String() {
		t.Fatal("maintainer key differs from the fixture identity")
	}
}

func checkMaintainersV2(t *testing.T) {
	l, err := maintainers.Load(td("maintainers", "2", "maintainers"))
	if err != nil {
		t.Fatal(err)
	}
	id := fixtureIdentity(t, "2")
	m, ok := l.Find(fixtureLogin)
	if !ok || m.Recipient.String() != id.Age.Recipient().String() || !m.Signing.Equal(id.Signing.Public()) {
		t.Fatalf("entries %+v", l.Entries())
	}
}

// Version 1 entries are unsigned: Get refuses them, and Rekey migrates them
// once a maintainer vouches for them.
func checkVaultV1(t *testing.T) {
	v := vault.New(td("vault", "1", "vault"), fixtureRepo)
	names, err := v.List()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "test-binary,test-text" {
		t.Fatalf("names %v", names)
	}
	old := fixtureIdentity(t, "1")
	noKeys := &maintainers.List{}
	if _, err := v.Get("test-text", old.Age, noKeys); !errors.Is(err, vault.ErrUnsigned) {
		t.Fatalf("version 1 entry: got %v", err)
	}

	// Migrate a copy: upgrade the identity, then rekey with a vouch.
	dir := t.TempDir()
	for _, n := range names {
		copyFile(t, td("vault", "1", "vault", n+".age"), filepath.Join(dir, n+".age"))
	}
	cp := identity.PathsFor(filepath.Join(t.TempDir(), "identity.age"))
	copyFile(t, td("identity", "1", "identity.age"), cp.Identity)
	copyFile(t, td("identity", "1", "identity.pub"), cp.Recipient)
	id, err := identity.Upgrade(cp, fixturePassphrase)
	if err != nil {
		t.Fatal(err)
	}
	l := &maintainers.List{}
	if err := l.Add(maintainers.Maintainer{Login: fixtureLogin, Recipient: id.Age.Recipient(), Signing: id.Signing.Public()}); err != nil {
		t.Fatal(err)
	}
	mv := vault.New(dir, fixtureRepo)
	var vouched []vault.Unverified
	if _, err := mv.Rekey(id.Age, l.Recipients(), vault.RekeyOptions{
		Verifier: l, Signer: signing.Signer{Login: fixtureLogin, Key: id.Signing},
		Vouch: func(u []vault.Unverified) (bool, error) { vouched = u; return true, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if len(vouched) != 2 || vouched[0] != (vault.Unverified{Name: "test-binary"}) || vouched[1] != (vault.Unverified{Name: "test-text"}) {
		t.Fatalf("vouched for %+v", vouched)
	}
	for name, want := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		e, err := mv.Get(name, id.Age, l)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(e.Value, want) || e.Signer != fixtureLogin || e.Version != vault.FormatVersion {
			t.Fatalf("%s: %+v", name, e)
		}
	}
}

// Version 2 entries are signed but not bound to a repository: Get refuses
// them, and Rekey migrates them once a maintainer vouches for them. A
// signature that does not verify is refused before anyone is asked.
func checkVaultV2(t *testing.T) {
	v := vault.New(td("vault", "2", "vault"), fixtureRepo)
	id := fixtureIdentity(t, "2")
	l, err := maintainers.Load(td("maintainers", "2", "maintainers"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get("test-text", id.Age, l); !errors.Is(err, vault.ErrUnbound) {
		t.Fatalf("version 2 entry: got %v", err)
	}

	dir := t.TempDir()
	for _, n := range []string{"test-text", "test-binary"} {
		copyFile(t, td("vault", "2", "vault", n+".age"), filepath.Join(dir, n+".age"))
	}
	mv := vault.New(dir, fixtureRepo)
	signer := signing.Signer{Login: fixtureLogin, Key: id.Signing}
	if _, err := mv.Rekey(id.Age, l.Recipients(), vault.RekeyOptions{
		Verifier: &maintainers.List{}, Signer: signer,
		Vouch: func([]vault.Unverified) (bool, error) {
			t.Fatal("asked to vouch for an unverified signature")
			return false, nil
		},
	}); err == nil {
		t.Fatal("rekeyed entries whose signer is no maintainer")
	}
	var vouched []vault.Unverified
	if _, err := mv.Rekey(id.Age, l.Recipients(), vault.RekeyOptions{
		Verifier: l, Signer: signer,
		Vouch: func(u []vault.Unverified) (bool, error) { vouched = u; return true, nil },
	}); err != nil {
		t.Fatal(err)
	}
	if len(vouched) != 2 || vouched[0] != (vault.Unverified{Name: "test-binary", Signer: fixtureLogin}) ||
		vouched[1] != (vault.Unverified{Name: "test-text", Signer: fixtureLogin}) {
		t.Fatalf("vouched for %+v", vouched)
	}
	for name, want := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		e, err := mv.Get(name, id.Age, l)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(e.Value, want) || e.Signer != fixtureLogin || e.Version != vault.FormatVersion || e.Repo != fixtureRepo {
			t.Fatalf("%s: %+v", name, e)
		}
	}
}

// Version 3 entries are bound to a repository.
func checkVaultV3(t *testing.T) {
	id := fixtureIdentity(t, "2")
	l, err := maintainers.Load(td("maintainers", "2", "maintainers"))
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New(td("vault", "3", "vault"), fixtureRepo)
	for name, want := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		e, err := v.Get(name, id.Age, l)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(e.Value, want) || e.Signer != fixtureLogin || e.Repo != fixtureRepo || e.Version != 3 {
			t.Fatalf("%s: %+v", name, e)
		}
	}
	other := vault.New(td("vault", "3", "vault"), "fixture-owner/other-repo")
	if _, err := other.Get("test-text", id.Age, l); !errors.Is(err, vault.ErrOtherRepository) {
		t.Fatalf("other repository: got %v", err)
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkLocalVaultsV1(t *testing.T) {
	s, err := localvault.Load(td("vaults", "1", "vaults"))
	if err != nil {
		t.Fatal(err)
	}
	vs := s.Vaults()
	if len(vs) != 2 || vs[0].Name != "release-kdbx" || vs[0].Type != localvault.TypeCommand ||
		vs[0].Passphrase != "Master password of release.kdbx" || len(vs[0].Secrets) != 2 || vs[1].Passphrase != "" {
		t.Fatalf("vaults %+v", vs)
	}
	e := s.Find("keystore")
	if len(e) != 1 || e[0].Vault.Name != "release-kdbx" || len(e[0].Secret.Args) != 8 || e[0].Secret.Args[5] != "Android keystore" {
		t.Fatalf("keystore %+v", e)
	}
	e = s.Find("token")
	if len(e) != 1 || strings.Join(e[0].Secret.Args, "|") != "printenv|RELEASE TOKEN|a b" {
		t.Fatalf("token %+v", e)
	}
}

func checkDeliveryV1(t *testing.T) {
	s, err := profiles.Load(td("delivery", "1", "delivery"))
	if err != nil {
		t.Fatal(err)
	}
	m := s.Match(".github/workflows/release.yml", "sign (arm64)")
	if len(m) != 1 || m[0].Name != "android" || !m[0].RequireProtectedRef || m[0].Environment != "release" ||
		!m[0].Allows("keystore-password") {
		t.Fatalf("android profile %+v", m)
	}
	m = s.Match(".github/workflows/delivery-test.yml", "receive")
	if len(m) != 1 || len(m[0].Refs) != 2 || len(m[0].Secrets) != 2 {
		t.Fatalf("test profile %+v", m)
	}
}

func checkRequestV1(t *testing.T) {
	data, err := os.ReadFile(td("request", "1", delivery.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	req, err := delivery.ParseRequest(data)
	if err != nil {
		t.Fatal(err)
	}
	if req.Recipient != fixtureIdentity(t, "1").Age.Recipient().String() || strings.Join(req.Secrets, ",") != "test-text,test-binary" {
		t.Fatalf("%+v", req)
	}
}

func checkAckV1(t *testing.T) {
	data, err := os.ReadFile(td("ack", "1", delivery.AckFile))
	if err != nil {
		t.Fatal(err)
	}
	ack, err := delivery.ParseAck(data)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Binding != fixtureBind {
		t.Fatalf("%+v", ack)
	}
}

func checkPayloadV1(t *testing.T) {
	data, err := os.ReadFile(td("payload", "1", "payload.age"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := delivery.Open(data, fixtureIdentity(t, "1").Age, delivery.Expect{Binding: fixtureBind})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Secrets["test-text"], textSecret) || !bytes.Equal(p.Secrets["test-binary"], binarySecret) {
		t.Fatal("payload values changed")
	}
}

func checkRequestV2(t *testing.T) {
	data, err := os.ReadFile(td("request", "2", delivery.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	req, err := delivery.ParseRequest(data)
	if err != nil {
		t.Fatal(err)
	}
	if req.Format != 2 || delivery.PayloadFormatFor(req.Format) != 2 ||
		req.Recipient != fixtureIdentity(t, "2").Age.Recipient().String() || strings.Join(req.Secrets, ",") != "test-text,test-binary" {
		t.Fatalf("%+v", req)
	}
}

func checkAckV2(t *testing.T) {
	data, err := os.ReadFile(td("ack", "2", delivery.AckFile))
	if err != nil {
		t.Fatal(err)
	}
	ack, err := delivery.ParseAck(data)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Binding != fixtureBind || ack.Nonce != fixtureNonce {
		t.Fatalf("%+v", ack)
	}
}

func checkPayloadV2(t *testing.T) {
	data, err := os.ReadFile(td("payload", "2", "payload.age"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(td("maintainers", "2", "maintainers"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	list, err := maintainers.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	id := fixtureIdentity(t, "2")
	p, err := delivery.Open(data, id.Age, delivery.Expect{
		Binding:     fixtureBind,
		Maintainers: list,
		Repository:  fixtureRepo,
		Recipient:   id.Age.Recipient().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Secrets["test-text"], textSecret) || !bytes.Equal(p.Secrets["test-binary"], binarySecret) ||
		p.Signer != fixtureLogin || p.Nonce != fixtureNonce {
		t.Fatal("payload changed")
	}
}
