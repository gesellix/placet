package delivery

import (
	"bytes"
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

const plainPassword = "recognisable-test-password\n"

var binding = Binding{RunID: "100", RunAttempt: "1", CheckRunID: "555"}

func TestSealOpen(t *testing.T) {
	id := newIdentity(t)
	p := Payload{Binding: binding, Secrets: map[string][]byte{
		"android-upload-keystore":          {0x00, 0xff, 0x10},
		"android-upload-keystore-password": []byte(plainPassword),
	}}
	ct, err := Seal(p, id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	// Long enough that random ciphertext cannot contain it by chance.
	if bytes.Contains(ct, []byte(plainPassword)) || !bytes.Contains(ct, []byte("mlkem768x25519")) {
		t.Fatal("ciphertext looks wrong")
	}
	got, err := Open(ct, id, binding)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Secrets["android-upload-keystore"], []byte{0x00, 0xff, 0x10}) {
		t.Fatal("binary secret changed")
	}
	if strings.Join(got.Names(), ",") != "android-upload-keystore,android-upload-keystore-password" {
		t.Fatalf("names %v", got.Names())
	}
}

func TestOpenRejectsOtherBinding(t *testing.T) {
	id := newIdentity(t)
	ct, err := Seal(Payload{Binding: binding, Secrets: map[string][]byte{"s": []byte("x")}}, id.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []Binding{
		{RunID: "101", RunAttempt: "1", CheckRunID: "555"},
		{RunID: "100", RunAttempt: "2", CheckRunID: "555"},
		{RunID: "100", RunAttempt: "1", CheckRunID: "556"},
	} {
		if _, err := Open(ct, id, other); err == nil {
			t.Errorf("accepted for %+v", other)
		}
	}
	if _, err := Open(ct, newIdentity(t), binding); err == nil {
		t.Error("decrypted with another identity")
	}
}

func TestSealRejectsClassicalRecipient(t *testing.T) {
	x, err := age.GenerateX25519Identity() //nolint:staticcheck // a classical key must be rejected
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Seal(Payload{Binding: binding}, x.Recipient().String()); err == nil {
		t.Fatal("sealed to an X25519 recipient")
	}
}

func TestParseRequest(t *testing.T) {
	r := newIdentity(t).Recipient().String()
	good := `{"format":1,"recipient":"` + r + `","id_token":"a.b.c","secrets":["k","p"]}`
	req, err := ParseRequest([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Secrets) != 2 {
		t.Fatalf("%+v", req)
	}

	bad := map[string]string{
		"newer format":     strings.Replace(good, `"format":1`, `"format":2`, 1),
		"old job field":    strings.Replace(good, `"format":1`, `"format":1,"job":"sign"`, 1),
		"classical key":    strings.Replace(good, r, "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", 1),
		"no token":         strings.Replace(good, `"id_token":"a.b.c"`, `"id_token":""`, 1),
		"no secrets":       strings.Replace(good, `["k","p"]`, `[]`, 1),
		"duplicate secret": strings.Replace(good, `["k","p"]`, `["k","k"]`, 1),
		"bad secret name":  strings.Replace(good, `["k","p"]`, `["../x"]`, 1),
		"unknown field":    strings.Replace(good, `"format":1`, `"format":1,"extra":true`, 1),
		"not json":         "nope",
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRequest([]byte(in)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestSealRejectsBadBinding(t *testing.T) {
	r := newIdentity(t).Recipient().String()
	for _, b := range []Binding{
		{RunID: "100", RunAttempt: "1", CheckRunID: ""},
		{RunID: "100", RunAttempt: "1", CheckRunID: "x1"},
		{RunID: "", RunAttempt: "1", CheckRunID: "555"},
	} {
		if _, err := Seal(Payload{Binding: b}, r); err == nil {
			t.Errorf("sealed for %+v", b)
		}
	}
}

func TestArtifactNames(t *testing.T) {
	if id, ok := RequestCheckRunID(RequestArtifact("555")); !ok || id != "555" {
		t.Fatal("request name does not round-trip")
	}
	if id, ok := AckCheckRunID(AckArtifact("555")); !ok || id != "555" {
		t.Fatal("ack name does not round-trip")
	}
	for _, n := range []string{"release-it-request-", "release-it-request-sign", "release-it-ack-1a", "other-555"} {
		if _, ok := RequestCheckRunID(n); ok {
			t.Errorf("%s accepted as request", n)
		}
		if _, ok := AckCheckRunID(n); ok {
			t.Errorf("%s accepted as ack", n)
		}
	}
	if got := PayloadRef(binding); got != "release-it/100-1-555" {
		t.Fatal(got)
	}
}
