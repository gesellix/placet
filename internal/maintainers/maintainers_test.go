package maintainers

import (
	"bytes"
	"strings"
	"testing"

	"filippo.io/age"
)

func newRecipient(t *testing.T) *age.HybridRecipient {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient()
}

func TestMarshalParseRoundTrip(t *testing.T) {
	l := &List{}
	b, a := newRecipient(t), newRecipient(t)
	if err := l.Add("bob", b); err != nil {
		t.Fatal(err)
	}
	if err := l.Add("Alice", a); err != nil {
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
	if got[0].Recipient.String() != a.String() {
		t.Fatal("recipient changed")
	}
	if len(parsed.Recipients()) != 2 {
		t.Fatal("recipients")
	}
}

func TestParseErrors(t *testing.T) {
	r := newRecipient(t).String()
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
	_ = l.Add("alice", newRecipient(t))
	if err := l.Remove("alice"); err == nil {
		t.Fatal("removed the last maintainer")
	}
	_ = l.Add("bob", newRecipient(t))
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
