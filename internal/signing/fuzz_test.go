package signing

import (
	"strings"
	"testing"
)

// FuzzParsePublicKey: the keys of the maintainers come from pull requests. What
// is accepted has one meaning, and no signature of zeros verifies with it.
func FuzzParsePublicKey(f *testing.F) {
	k, err := Generate()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(k.Public().String())
	f.Add(publicPrefix)
	f.Add(publicPrefix + strings.Repeat("A", 64))
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePublicKey(s)
		if err != nil {
			return
		}
		again, err := ParsePublicKey(p.String())
		if err != nil || !p.Equal(again) {
			t.Fatalf("%q does not survive being written: %v", s, err)
		}
		if p.Verify("fuzz", []byte("message"), make([]byte, 64+3309)) == nil {
			t.Fatalf("a signature of zeros verifies with %q", s)
		}
	})
}
