package signing

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestSignVerify(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	sig, err := k.Sign("ctx", msg)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if err := pub.Verify("ctx", msg, sig); err != nil {
		t.Fatal(err)
	}
	if pub.Verify("other ctx", msg, sig) == nil {
		t.Fatal("verified for another context")
	}
	if pub.Verify("ctx", []byte("messagf"), sig) == nil {
		t.Fatal("verified another message")
	}
	other, _ := Generate()
	if other.Public().Verify("ctx", msg, sig) == nil {
		t.Fatal("verified with another key")
	}
	if pub.Verify("ctx", msg, sig[:10]) == nil {
		t.Fatal("verified a truncated signature")
	}
}

// Each half must hold on its own: a valid Ed25519 part does not make up for
// a broken ML-DSA part, and the other way around.
func TestBothPartsRequired(t *testing.T) {
	k, _ := Generate()
	msg := []byte("message")
	sig, _ := k.Sign("ctx", msg)
	for _, i := range []int{0, ed25519.SignatureSize + 5, len(sig) - 1} {
		broken := append([]byte(nil), sig...)
		broken[i] ^= 0x01
		if k.Public().Verify("ctx", msg, broken) == nil {
			t.Errorf("verified with byte %d flipped", i)
		}
	}
}

func TestEncodings(t *testing.T) {
	k, _ := Generate()
	k2, err := ParsePrivateKey(k.String())
	if err != nil {
		t.Fatal(err)
	}
	if !k2.Public().Equal(k.Public()) {
		t.Fatal("private key does not round-trip")
	}
	p, err := ParsePublicKey(k.Public().String())
	if err != nil {
		t.Fatal(err)
	}
	if !p.Equal(k.Public()) || !strings.HasPrefix(p.String(), "release-it-sig1:") {
		t.Fatal("public key does not round-trip")
	}
	for _, bad := range []string{"", "release-it-sig1:", "release-it-sig1:!!", "age1pq1abc", "release-it-sig1:" + strings.Repeat("A", 40)} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("public key %q accepted", bad)
		}
	}
	for _, bad := range []string{"", "RELEASE-IT-SIG-SECRET-1:", "RELEASE-IT-SIG-SECRET-1:AAAA", k.Public().String()} {
		if _, err := ParsePrivateKey(bad); err == nil {
			t.Errorf("private key %q accepted", bad)
		}
	}
}
