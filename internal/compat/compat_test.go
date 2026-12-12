// Package compat checks that this release-it reads every file format
// version that was written before (SPEC.md section 10.3, CLAUDE.md).
//
// testdata/<format>/<version>/ holds files as an earlier release-it wrote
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
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/delivery"
	"github.com/gesellix/release-it/internal/identity"
	"github.com/gesellix/release-it/internal/maintainers"
	"github.com/gesellix/release-it/internal/profiles"
	"github.com/gesellix/release-it/internal/vault"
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
environment: release-it-test
ref:         refs/heads/main refs/heads/delivery-test
secrets:     test-text
secrets:     test-binary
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

func fixtureIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := identity.Load(identity.PathsFor(td("identity", "1", "identity.age")), fixturePassphrase)
	if err != nil {
		t.Fatalf("load the fixture identity: %v", err)
	}
	return id
}

// generateV1 writes the format 1 fixtures that are missing.
func generateV1(t *testing.T) {
	t.Helper()
	paths := identity.PathsFor(td("identity", "1", "identity.age"))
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
	id := fixtureIdentity(t)
	rcpt := id.Recipient()

	l := &maintainers.List{}
	if err := l.Add(fixtureLogin, rcpt); err != nil {
		t.Fatal(err)
	}
	writeMissing(t, td("maintainers", "1", "maintainers"), l.Marshal())

	vdir := td("vault", "1", "vault")
	v := vault.New(vdir)
	for name, value := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		if !exists(t, filepath.Join(vdir, name+".age")) {
			if err := v.Put(name, value, []age.Recipient{rcpt}); err != nil {
				t.Fatal(err)
			}
		}
	}

	writeMissing(t, td("delivery", "1", "delivery"), []byte(deliveryV1))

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
		}, rcpt.String())
		if err != nil {
			t.Fatal(err)
		}
		writeMissing(t, td("payload", "1", "payload.age"), sealed)
	}
}

func TestFixtures(t *testing.T) {
	if *update {
		generateV1(t)
	}
	t.Run("identity/1", checkIdentityV1)
	t.Run("maintainers/1", checkMaintainersV1)
	t.Run("vault/1", checkVaultV1)
	t.Run("delivery/1", checkDeliveryV1)
	t.Run("request/1", checkRequestV1)
	t.Run("ack/1", checkAckV1)
	t.Run("payload/1", checkPayloadV1)
}

func checkIdentityV1(t *testing.T) {
	paths := identity.PathsFor(td("identity", "1", "identity.age"))
	id := fixtureIdentity(t)
	rcpt, err := identity.LoadRecipient(paths)
	if err != nil {
		t.Fatal(err)
	}
	if rcpt.String() != id.Recipient().String() {
		t.Fatal("identity.pub does not belong to identity.age")
	}
	if _, err := identity.Load(paths, "wrong passphrase"); err == nil {
		t.Fatal("loaded with a wrong passphrase")
	}
}

func checkMaintainersV1(t *testing.T) {
	l, err := maintainers.Load(td("maintainers", "1", "maintainers"))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := l.Find(fixtureLogin)
	if !ok || len(l.Entries()) != 1 {
		t.Fatalf("entries %+v", l.Entries())
	}
	if m.Recipient.String() != fixtureIdentity(t).Recipient().String() {
		t.Fatal("maintainer key differs from the fixture identity")
	}
}

func checkVaultV1(t *testing.T) {
	v := vault.New(td("vault", "1", "vault"))
	names, err := v.List()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "test-binary,test-text" {
		t.Fatalf("names %v", names)
	}
	id := fixtureIdentity(t)
	for name, want := range map[string][]byte{"test-text": textSecret, "test-binary": binarySecret} {
		got, err := v.Get(name, id)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: value changed", name)
		}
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
	if req.Recipient != fixtureIdentity(t).Recipient().String() || strings.Join(req.Secrets, ",") != "test-text,test-binary" {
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
	p, err := delivery.Open(data, fixtureIdentity(t), fixtureBind)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Secrets["test-text"], textSecret) || !bytes.Equal(p.Secrets["test-binary"], binarySecret) {
		t.Fatal("payload values changed")
	}
}
