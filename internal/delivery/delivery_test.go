package delivery

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/signing"
	"github.com/gesellix/placet/internal/vault"
)

func newIdentity(t *testing.T) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newSigner(t *testing.T, login string) vault.Signer {
	t.Helper()
	k, err := signing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return vault.Signer{Login: login, Key: k}
}

// keys is a maintainers list reduced to what Open needs.
type keys map[string]*signing.PublicKey

func (k keys) SigningKey(login string) (*signing.PublicKey, bool) {
	p, ok := k[login]
	return p, ok
}

const plainPassword = "recognisable-test-password\n"

var binding = Binding{RunID: "100", RunAttempt: "1", CheckRunID: "555"}

const repo = "owner/repo"

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want an error about %q", err, want)
	}
}

// signed is a ready-made format 2 setup: a runner key, a maintainer and the
// expectation the runner would check against.
type signed struct {
	id     *age.HybridIdentity
	signer vault.Signer
	expect Expect
}

func newSigned(t *testing.T) *signed {
	t.Helper()
	s := &signed{id: newIdentity(t), signer: newSigner(t, "alice")}
	s.expect = Expect{
		Binding:     binding,
		Maintainers: keys{"alice": s.signer.Key.Public()},
		Repository:  repo,
		Recipient:   s.id.Recipient().String(),
	}
	return s
}

func (s *signed) payload(secrets map[string][]byte) Payload {
	return Payload{Binding: binding, Secrets: secrets, Repository: repo, Nonce: "nonce-1"}
}

func (s *signed) seal(t *testing.T, p Payload) []byte {
	t.Helper()
	ct, err := Seal(p, s.id.Recipient().String(), 2, &s.signer)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// encryptRaw encrypts any plaintext to a recipient, to build payloads Seal
// would never write.
func encryptRaw(t *testing.T, r age.Recipient, plain []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// signRaw builds a format 2 plaintext from a body, signed by signer as
// login.
func signRaw(t *testing.T, signer vault.Signer, login string, body []byte) []byte {
	t.Helper()
	signedPart := append([]byte(payloadMagic+" 2\n"), body...)
	sig, err := signer.Key.Sign(payloadSignContext, signedPart)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf("%s\n%s %s\n", signedPart, login, base64.RawURLEncoding.EncodeToString(sig)))
}

func body(t *testing.T, format int, p Payload) []byte {
	t.Helper()
	b, err := json.Marshal(payloadJSON{Format: format, Payload: p})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenSigned(t *testing.T) {
	s := newSigned(t)
	ct := s.seal(t, s.payload(map[string][]byte{
		"android-upload-keystore":          {0x00, 0xff, 0x10},
		"android-upload-keystore-password": []byte(plainPassword),
	}))
	// Long enough that random ciphertext cannot contain it by chance.
	if bytes.Contains(ct, []byte(plainPassword)) || !bytes.Contains(ct, []byte("mlkem768x25519")) {
		t.Fatal("ciphertext looks wrong")
	}
	// The repository name is compared without case, as GitHub does.
	s.expect.Repository = "Owner/Repo"
	got, err := Open(ct, s.id, s.expect)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Secrets["android-upload-keystore"], []byte{0x00, 0xff, 0x10}) {
		t.Fatal("binary secret changed")
	}
	if strings.Join(got.Names(), ",") != "android-upload-keystore,android-upload-keystore-password" {
		t.Fatalf("names %v", got.Names())
	}
	if got.Signer != "alice" || got.Nonce != "nonce-1" || got.Recipient != s.id.Recipient().String() {
		t.Fatalf("%+v", got)
	}
}

func TestSealOpenUnsigned(t *testing.T) {
	id := newIdentity(t)
	ct, err := Seal(Payload{Binding: binding, Secrets: map[string][]byte{"s": []byte("x")}, Repository: repo, Nonce: "n"}, id.Recipient().String(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(ct, id, Expect{Binding: binding})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Secrets["s"]) != "x" || got.Signer != "" || got.Nonce != "" || got.Repository != "" {
		t.Fatalf("format 1 carries only binding and secrets: %+v", got)
	}
}

// A runner that checks signatures must not fall back to format 1: anyone
// can encrypt to its key.
func TestOpenRefusesUnsignedWhenCheckingSignatures(t *testing.T) {
	s := newSigned(t)
	ct, err := Seal(Payload{Binding: binding, Secrets: map[string][]byte{"s": []byte("x")}}, s.id.Recipient().String(), 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(ct, s.id, s.expect)
	wantErr(t, err, "unsigned")
}

func TestOpenRefusesSignedWithoutMaintainers(t *testing.T) {
	s := newSigned(t)
	ct := s.seal(t, s.payload(map[string][]byte{"s": []byte("x")}))
	_, err := Open(ct, s.id, Expect{Binding: binding})
	wantErr(t, err, "no maintainers list")
}

func TestOpenRejectsSigner(t *testing.T) {
	s := newSigned(t)
	p := s.payload(map[string][]byte{"s": []byte("x")})

	t.Run("not a maintainer", func(t *testing.T) {
		mallory := newSigner(t, "mallory")
		ct, err := Seal(p, s.id.Recipient().String(), 2, &mallory)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Open(ct, s.id, s.expect)
		wantErr(t, err, "signed by mallory, who is not a maintainer")
	})
	t.Run("another key under a maintainer's login", func(t *testing.T) {
		impostor := newSigner(t, "alice")
		ct, err := Seal(p, s.id.Recipient().String(), 2, &impostor)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Open(ct, s.id, s.expect)
		wantErr(t, err, "does not verify")
	})
	t.Run("body changed after signing", func(t *testing.T) {
		plain := signRaw(t, s.signer, "alice", body(t, 2, Payload{Binding: binding, Secrets: map[string][]byte{"s": []byte("x")},
			Repository: repo, Recipient: s.expect.Recipient, Nonce: "n", Signer: "alice"}))
		plain = bytes.Replace(plain, []byte(`"nonce":"n"`), []byte(`"nonce":"m"`), 1)
		_, err := Open(encryptRaw(t, s.id.Recipient(), plain), s.id, s.expect)
		wantErr(t, err, "does not verify")
	})
	t.Run("signature line names another signer than the body", func(t *testing.T) {
		bob := newSigner(t, "bob")
		s.expect.Maintainers = keys{"alice": s.signer.Key.Public(), "bob": bob.Key.Public()}
		plain := signRaw(t, bob, "bob", body(t, 2, Payload{Binding: binding, Secrets: map[string][]byte{"s": []byte("x")},
			Repository: repo, Recipient: s.expect.Recipient, Nonce: "n", Signer: "alice"}))
		_, err := Open(encryptRaw(t, s.id.Recipient(), plain), s.id, s.expect)
		wantErr(t, err, `names signer "alice" but is signed by "bob"`)
	})
}

func TestOpenRejectsOtherBinding(t *testing.T) {
	s := newSigned(t)
	ct := s.seal(t, s.payload(map[string][]byte{"s": []byte("x")}))
	for _, other := range []Binding{
		{RunID: "101", RunAttempt: "1", CheckRunID: "555"},
		{RunID: "100", RunAttempt: "2", CheckRunID: "555"},
		{RunID: "100", RunAttempt: "1", CheckRunID: "556"},
	} {
		e := s.expect
		e.Binding = other
		_, err := Open(ct, s.id, e)
		wantErr(t, err, "the payload is for run 100 attempt 1 check run 555")
	}
	_, err := Open(ct, newIdentity(t), s.expect)
	wantErr(t, err, "decrypt the payload")
}

func TestOpenRejectsOtherRepositoryOrKey(t *testing.T) {
	s := newSigned(t)
	ct := s.seal(t, s.payload(map[string][]byte{"s": []byte("x")}))

	e := s.expect
	e.Repository = "owner/other"
	_, err := Open(ct, s.id, e)
	wantErr(t, err, `for repository "owner/repo", not "owner/other"`)

	e = s.expect
	e.Repository = ""
	_, err = Open(ct, s.id, e)
	wantErr(t, err, "for repository")

	e = s.expect
	e.Recipient = newIdentity(t).Recipient().String()
	_, err = Open(ct, s.id, e)
	wantErr(t, err, "another runner key")
}

// Every way a decrypted payload can be malformed. The name check matters
// most: the runner writes each secret to secrets/<name>.
func TestOpenRejectsMalformed(t *testing.T) {
	s := newSigned(t)
	r := s.id.Recipient()
	good := Payload{Binding: binding, Secrets: map[string][]byte{"s": []byte("x")},
		Repository: repo, Recipient: s.expect.Recipient, Nonce: "n", Signer: "alice"}
	withName := func(name string) Payload {
		p := good
		p.Secrets = map[string][]byte{name: []byte("x")}
		return p
	}
	goodBody := body(t, 2, good)

	cases := map[string]struct {
		plain    []byte
		unsigned bool // checked like an older runner, without a maintainers list
		want     string
	}{
		"no header":              {plain: []byte("placet-payload 2"), want: "no header"},
		"wrong magic":            {plain: append([]byte("other-payload 2\n"), goodBody...), want: "not a placet payload"},
		"junk after the version": {plain: append([]byte("placet-payload 2 x\n"), goodBody...), want: "not a placet payload"},
		"version 0":              {plain: append([]byte("placet-payload 0\n"), goodBody...), want: "payload format 0"},
		"newer version":          {plain: append([]byte("placet-payload 3\n"), goodBody...), want: "payload format 3, this placet reads up to 2"},
		"no signature line":      {plain: append([]byte("placet-payload 2\n"), goodBody...), want: "no signature line"},
		"signature line without a newline": {
			plain: append(append([]byte("placet-payload 2\n"), goodBody...), []byte("\nalice c2ln")...),
			want:  "no signature line",
		},
		"extra line": {
			plain: append(signRaw(t, s.signer, "alice", goodBody), []byte("more\n")...),
			want:  "no signature line",
		},
		"signature line without a login": {
			plain: append(append([]byte("placet-payload 2\n"), goodBody...), []byte("\nc2ln\n")...),
			want:  "signature line is malformed",
		},
		"signature not base64": {
			plain: append(append([]byte("placet-payload 2\n"), goodBody...), []byte("\nalice !!!\n")...),
			want:  "signature line is malformed",
		},
		"body not json": {plain: signRaw(t, s.signer, "alice", []byte("nope")), want: "parse the payload"},
		"unknown field": {
			plain: signRaw(t, s.signer, "alice", bytes.Replace(goodBody, []byte(`{"format":2`), []byte(`{"format":2,"extra":1`), 1)),
			want:  "parse the payload",
		},
		"data after the body":    {plain: signRaw(t, s.signer, "alice", append(append([]byte(nil), goodBody...), []byte(` {}`)...)), want: "data after the body"},
		"format fields disagree": {plain: signRaw(t, s.signer, "alice", body(t, 1, good)), want: "format fields disagree"},
		"no nonce": {
			plain: signRaw(t, s.signer, "alice", body(t, 2, func() Payload { p := good; p.Nonce = ""; return p }())),
			want:  "no nonce",
		},
		"path in a signed secret name": {plain: signRaw(t, s.signer, "alice", body(t, 2, withName("../x"))), want: "invalid secret name"},
		"path in an unsigned secret name": {
			plain:    append([]byte("placet-payload 1\n"), body(t, 1, Payload{Binding: binding, Secrets: map[string][]byte{"a/b": []byte("x")}})...),
			unsigned: true,
			want:     "invalid secret name",
		},
		"empty secret name": {plain: signRaw(t, s.signer, "alice", body(t, 2, withName(""))), want: "invalid secret name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := s.expect
			if tc.unsigned {
				e = Expect{Binding: binding}
			}
			_, err := Open(encryptRaw(t, r, tc.plain), s.id, e)
			wantErr(t, err, tc.want)
		})
	}
}

func TestOpenRejectsTooLarge(t *testing.T) {
	if testing.Short() {
		t.Skip("encrypts 64 MiB")
	}
	s := newSigned(t)
	plain := make([]byte, maxPayloadSize+1)
	copy(plain, "placet-payload 2\n")
	_, err := Open(encryptRaw(t, s.id.Recipient(), plain), s.id, s.expect)
	wantErr(t, err, "too large")
}

func TestSealRejects(t *testing.T) {
	s := newSigned(t)
	rcpt := s.id.Recipient().String()
	p := s.payload(map[string][]byte{"s": []byte("x")})

	_, err := Seal(p, rcpt, 2, nil)
	wantErr(t, err, "needs a signer")
	_, err = Seal(Payload{Binding: binding, Nonce: "n"}, rcpt, 2, &s.signer)
	wantErr(t, err, "needs the repository and a nonce")
	_, err = Seal(Payload{Binding: binding, Repository: repo}, rcpt, 2, &s.signer)
	wantErr(t, err, "needs the repository and a nonce")
	_, err = Seal(p, rcpt, 1, &s.signer)
	wantErr(t, err, "cannot be signed")
	_, err = Seal(p, rcpt, 3, &s.signer)
	wantErr(t, err, "cannot write payload format 3")

	x, err := age.GenerateX25519Identity() //nolint:staticcheck // a classical key must be rejected
	if err != nil {
		t.Fatal(err)
	}
	_, err = Seal(p, x.Recipient().String(), 2, &s.signer)
	wantErr(t, err, "post-quantum")

	for _, b := range []Binding{
		{RunID: "100", RunAttempt: "1", CheckRunID: ""},
		{RunID: "100", RunAttempt: "1", CheckRunID: "x1"},
		{RunID: "", RunAttempt: "1", CheckRunID: "555"},
	} {
		bad := p
		bad.Binding = b
		if _, err := Seal(bad, rcpt, 2, &s.signer); err == nil {
			t.Errorf("sealed for %+v", b)
		}
	}
}

func TestPayloadFormatFor(t *testing.T) {
	for req, want := range map[int]int{1: 1, 2: 2} {
		if got := PayloadFormatFor(req); got != want {
			t.Errorf("request %d: payload %d, want %d", req, got, want)
		}
	}
}

func TestNewNonce(t *testing.T) {
	a, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewNonce()
	if a == b || len(a) != 43 {
		t.Fatalf("%q %q", a, b)
	}
}

func TestParseRequest(t *testing.T) {
	r := newIdentity(t).Recipient().String()
	good := `{"format":2,"recipient":"` + r + `","id_token":"a.b.c","secrets":["k","p"]}`
	for _, in := range []string{good, strings.Replace(good, `"format":2`, `"format":1`, 1)} {
		req, err := ParseRequest([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if len(req.Secrets) != 2 {
			t.Fatalf("%+v", req)
		}
	}

	bad := map[string]struct{ in, want string }{
		"newer format":     {strings.Replace(good, `"format":2`, `"format":3`, 1), "request format 3"},
		"format 0":         {strings.Replace(good, `"format":2`, `"format":0`, 1), "request format 0"},
		"old job field":    {strings.Replace(good, `"format":2`, `"format":2,"job":"sign"`, 1), "unknown field"},
		"classical key":    {strings.Replace(good, r, "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", 1), "post-quantum"},
		"no token":         {strings.Replace(good, `"id_token":"a.b.c"`, `"id_token":""`, 1), "no ID token"},
		"no secrets":       {strings.Replace(good, `["k","p"]`, `[]`, 1), "names no secrets"},
		"duplicate secret": {strings.Replace(good, `["k","p"]`, `["k","k"]`, 1), "requested twice"},
		"bad secret name":  {strings.Replace(good, `["k","p"]`, `["../x"]`, 1), "invalid secret name"},
		"unknown field":    {strings.Replace(good, `"format":2`, `"format":2,"extra":true`, 1), "unknown field"},
		"not json":         {"nope", "parse request"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRequest([]byte(tc.in))
			wantErr(t, err, tc.want)
		})
	}
}

func TestParseAck(t *testing.T) {
	b := `"run_id":"100","run_attempt":"1","check_run_id":"555"`
	for _, in := range []string{`{"format":1,` + b + `}`, `{"format":2,` + b + `,"nonce":"n"}`} {
		a, err := ParseAck([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if a.Binding != binding {
			t.Fatalf("%+v", a)
		}
	}
	bad := map[string]struct{ in, want string }{
		"format 2 without nonce": {`{"format":2,` + b + `}`, "with a nonce false"},
		"format 1 with nonce":    {`{"format":1,` + b + `,"nonce":"n"}`, "with a nonce true"},
		"newer format":           {`{"format":3,` + b + `,"nonce":"n"}`, "acknowledgement format 3"},
		"bad binding":            {`{"format":2,"run_id":"100","run_attempt":"1","check_run_id":"x","nonce":"n"}`, "invalid check run ID"},
		"unknown field":          {`{"format":2,` + b + `,"nonce":"n","x":1}`, "unknown field"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParseAck([]byte(tc.in))
			wantErr(t, err, tc.want)
		})
	}
}

func TestArtifactNames(t *testing.T) {
	if id, ok := RequestCheckRunID(RequestArtifact("555")); !ok || id != "555" {
		t.Fatal("request name does not round-trip")
	}
	if id, ok := AckCheckRunID(AckArtifact("555")); !ok || id != "555" {
		t.Fatal("ack name does not round-trip")
	}
	for _, n := range []string{"placet-request-", "placet-request-sign", "placet-ack-1a", "other-555"} {
		if _, ok := RequestCheckRunID(n); ok {
			t.Errorf("%s accepted as request", n)
		}
		if _, ok := AckCheckRunID(n); ok {
			t.Errorf("%s accepted as ack", n)
		}
	}
	if got := PayloadRef(binding); got != "placet/100-1-555" {
		t.Fatal(got)
	}
}

func TestSealRefusesPayloadsTheRunnerWouldRefuse(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, MaxPayload*3/4+1) // base64 in the JSON body makes it 4/3 as large
	p := Payload{Binding: Binding{RunID: "1", RunAttempt: "1", CheckRunID: "2"}, Secrets: map[string][]byte{"big": big}}
	_, err = Seal(p, id.Recipient().String(), 1, nil)
	if err == nil || !strings.Contains(err.Error(), "deliver fewer or smaller secrets") {
		t.Fatalf("got %v", err)
	}
}

// A newer format is named as such, also when it brings fields this version
// does not know.
func TestNewerFormatAsksForAnUpdate(t *testing.T) {
	newer := []byte(`{"format": 99, "something_new": true}`)
	if _, err := ParseRequest(newer); err == nil || !strings.Contains(err.Error(), "request format 99") || !strings.Contains(err.Error(), "update placet") {
		t.Errorf("request: %v", err)
	}
	if _, err := ParseAck(newer); err == nil || !strings.Contains(err.Error(), "acknowledgement format 99") || !strings.Contains(err.Error(), "update placet") {
		t.Errorf("acknowledgement: %v", err)
	}
	if _, err := ParseRequest([]byte(`{"format": 2, "something_new": true}`)); err == nil || !strings.Contains(err.Error(), "something_new") {
		t.Errorf("unknown field in a known format: %v", err)
	}
}
