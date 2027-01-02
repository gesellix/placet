package delivery

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"filippo.io/age"
)

// FuzzParseRequest: a request comes from a job of the repository. What is
// accepted passes its own check and survives being written and read again.
func FuzzParseRequest(f *testing.F) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		f.Fatal(err)
	}
	for format := range RequestFormat + 2 {
		b, err := json.Marshal(Request{Format: format, Recipient: id.Recipient().String(), IDToken: "a.b.c", Secrets: []string{"keystore"}})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"format":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParseRequest(data)
		if err != nil {
			return
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseRequest(b)
		if err != nil || !reflect.DeepEqual(again, r) {
			t.Fatalf("%s was read as %+v, and again as %+v, %v", data, r, again, err)
		}
	})
}

// FuzzParseAck: anybody who can upload an artifact can write one.
func FuzzParseAck(f *testing.F) {
	f.Add([]byte(`{"format":1,"run_id":"1","run_attempt":"1","check_run_id":"2"}`))
	f.Add([]byte(`{"format":2,"run_id":"1","run_attempt":"1","check_run_id":"2","nonce":"n"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := ParseAck(data)
		if err != nil {
			return
		}
		if (a.Format >= 2) != (a.Nonce != "") {
			t.Fatalf("format %d was accepted with the nonce %q", a.Format, a.Nonce)
		}
	})
}

// FuzzSplitPayload: what is checked as signed is exactly what is used.
func FuzzSplitPayload(f *testing.F) {
	f.Add([]byte(payloadMagic+" 1\n{}"), false)
	f.Add([]byte(payloadMagic+" 2\n{}\nlogin c2ln\n"), true)
	f.Add([]byte(payloadMagic+" 2\n\n\n"), true)
	f.Fuzz(func(t *testing.T, plain []byte, signed bool) {
		version, signedPart, body, sigLine, err := splitPayload(plain, signed)
		if err != nil {
			return
		}
		if signed != (version >= 2) {
			t.Fatalf("format %d was accepted with signed %t", version, signed)
		}
		if !signed {
			return
		}
		whole := append(append(bytes.Clone(signedPart), '\n'), append(bytes.Clone(sigLine), '\n')...)
		if !bytes.Equal(whole, plain) || !bytes.HasSuffix(signedPart, append([]byte("\n"), body...)) {
			t.Fatalf("%q is split into %q, %q and %q", plain, signedPart, body, sigLine)
		}
	})
}
