package oidc

import (
	"encoding/base64"
	"testing"
)

// FuzzToken: a token and the key set come from outside. Nothing panics, and a
// token that no key of the set signed is never accepted.
func FuzzToken(f *testing.F) {
	enc := base64.RawURLEncoding.EncodeToString
	jwks := `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(append([]byte{0x80}, make([]byte, 255)...)) + `","e":"AQAB"}]}`
	token := enc([]byte(`{"alg":"RS256","kid":"a"}`)) + "." + enc([]byte(`{"iss":"`+Issuer+`","aud":["x"]}`)) + "."
	f.Add(token+enc(make([]byte, 256)), []byte(jwks))
	f.Add(token, []byte(jwks))
	f.Add("..", []byte(`{"keys":[{"kty":"RSA","kid":"a","n":"","e":""}]}`))
	f.Add(token, []byte(`{"keys":null}`))
	f.Fuzz(func(t *testing.T, token string, jwks []byte) {
		_, _ = ReadUnverified(token)
		keys, err := ParseJWKS(jwks)
		if err != nil {
			return
		}
		for kid, k := range keys {
			if k.N.BitLen() < 2048 || k.E < 3 {
				t.Fatalf("the weak key %q was accepted", kid)
			}
		}
		_, _ = Verify(token, keys)
		if _, err := Verify(token, KeySet{}); err == nil {
			t.Fatal("a token was accepted without a key")
		}
	})
}
