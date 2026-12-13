package maintainers

import (
	"bytes"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/signing"
)

func newRecipient(t *testing.T) *age.HybridRecipient {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient()
}

func newSigning(t *testing.T) *signing.PublicKey {
	t.Helper()
	k, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func TestMarshalParseRoundTrip(t *testing.T) {
	l := &List{}
	b, a := newRecipient(t), newRecipient(t)
	sk := newSigning(t)
	if err := l.Add(Maintainer{Login: "bob", Recipient: b}); err != nil {
		t.Fatal(err)
	}
	if err := l.Add(Maintainer{Login: "Alice", Recipient: a, Signing: sk}); err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(bytes.NewReader(l.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	got := parsed.Entries()
	if len(got) != 2 || got[0].Login != "Alice" || got[1].Login != "bob" {
		t.Fatalf("got %+v", got)
	}
	if got[0].Recipient.String() != a.String() || !got[0].Signing.Equal(sk) || got[1].Signing != nil {
		t.Fatal("keys changed")
	}
	if k, ok := parsed.SigningKey("alice"); !ok || !k.Equal(sk) {
		t.Fatal("SigningKey")
	}
	if _, ok := parsed.SigningKey("bob"); ok {
		t.Fatal("bob has no signing key")
	}
	if m, ok := parsed.FindByRecipient(b); !ok || m.Login != "bob" {
		t.Fatal("FindByRecipient")
	}
	if !strings.Contains(string(l.Marshal()), "format 2\n") {
		t.Fatal("not written as format 2")
	}
	if len(parsed.Recipients()) != 2 {
		t.Fatal("recipients")
	}
}

func TestParseErrors(t *testing.T) {
	r := newRecipient(t).String()
	sig := newSigning(t).String()
	x25519, err := age.GenerateX25519Identity() //nolint:staticcheck // a classical key must be rejected
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"no format line":   "alice " + r + "\n",
		"newer format":     "format 99\nalice " + r + "\n",
		"empty list":       "format 1\n",
		"classical key":    "format 1\nalice " + x25519.Recipient().String() + "\n",
		"ssh key":          "format 1\nalice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA\n",
		"duplicate login":  "format 1\nalice " + r + "\nALICE " + newRecipient(t).String() + "\n",
		"duplicate key":    "format 1\nalice " + r + "\nbob " + r + "\n",
		"invalid login":    "format 1\n-alice " + r + "\n",
		"missing key":      "format 1\nalice\n",
		"no file at all":   "",
		"garbage version":  "format x\n",
		"comment only":     "# nothing\n",
		"extra field":      "format 1\nalice " + r + " extra\n",
		"sig key in v1":    "format 1\nalice " + r + " " + sig + "\n",
		"bad sig key":      "format 2\nalice " + r + " placet-sig1:AAAA\n",
		"v2 extra field":   "format 2\nalice " + r + " " + sig + " extra\n",
		"duplicate sig":    "format 2\nalice " + r + " " + sig + "\nbob " + newRecipient(t).String() + " " + sig + "\n",
		"bad format token": "version 1\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(in)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseIgnoresCommentsAndBlankLines(t *testing.T) {
	in := "# header\n\nformat 1\n  # note\nalice " + newRecipient(t).String() + "\n\n"
	l, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := l.Find("ALICE"); !ok {
		t.Fatal("case-insensitive find failed")
	}
}

func TestRemove(t *testing.T) {
	l := &List{}
	_ = l.Add(Maintainer{Login: "alice", Recipient: newRecipient(t)})
	if err := l.Remove("alice"); err == nil {
		t.Fatal("removed the last maintainer")
	}
	_ = l.Add(Maintainer{Login: "bob", Recipient: newRecipient(t)})
	if err := l.Remove("Alice"); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove("carol"); err == nil {
		t.Fatal("removed someone not in the list")
	}
	if got := l.Entries(); len(got) != 1 || got[0].Login != "bob" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseVersion1(t *testing.T) {
	l, err := Parse(strings.NewReader("format 1\nalice " + newRecipient(t).String() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := l.Find("alice"); m.Signing != nil {
		t.Fatal("version 1 entry with a signing key")
	}
}

func TestReplace(t *testing.T) {
	l := &List{}
	a, b := newRecipient(t), newRecipient(t)
	_ = l.Add(Maintainer{Login: "alice", Recipient: a})
	_ = l.Add(Maintainer{Login: "bob", Recipient: b})
	sk := newSigning(t)
	if err := l.Replace(Maintainer{Login: "ALICE", Recipient: a, Signing: sk}); err != nil {
		t.Fatal(err)
	}
	if m, _ := l.Find("alice"); m.Login != "alice" || !m.Signing.Equal(sk) {
		t.Fatalf("%+v", m)
	}
	if err := l.Replace(Maintainer{Login: "alice", Recipient: b}); err == nil {
		t.Fatal("took bob's age key")
	}
	if err := l.Replace(Maintainer{Login: "bob", Recipient: b, Signing: sk}); err == nil {
		t.Fatal("took alice's signing key")
	}
	if err := l.Replace(Maintainer{Login: "carol", Recipient: newRecipient(t)}); err == nil {
		t.Fatal("replaced someone not in the list")
	}
}

func TestMayRelease(t *testing.T) {
	for role, want := range map[string]bool{"admin": true, "maintain": true, "write": false, "triage": false, "read": false, "releaser": false, "": false} {
		if MayRelease(role) != want {
			t.Errorf("%q: %v", role, !want)
		}
	}
}
