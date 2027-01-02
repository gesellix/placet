package vault

import (
	"bytes"
	"testing"
)

// FuzzParse: a decrypted entry may be written by anybody who knows the public
// keys, which are in the repository. A signed entry keeps all of its parts in the
// signed text, so none can be changed without the signature failing.
func FuzzParse(f *testing.F) {
	const name = "keystore"
	f.Add([]byte(magic + " 1\nname: keystore\n\nvalue"))
	f.Add([]byte(magic + " 2\nname: keystore\nsigner: a\nsignature: c2ln\n\nvalue"))
	f.Add([]byte(magic + " 3\nname: keystore\nrepository: a/b\nsigner: a\nsignature: c2ln\n\nvalue\n"))
	f.Add([]byte(magic + " 3\nname: other\n\n"))
	f.Fuzz(func(t *testing.T, plain []byte) {
		e, err := parse(name, bytes.NewReader(plain))
		if err != nil {
			return
		}
		if e.Version < 1 || e.Version > FormatVersion || !bytes.HasSuffix(plain, e.Value) {
			t.Fatalf("%q was read as format %d with the value %q", plain, e.Version, e.Value)
		}
		if (e.Version >= 2) != (e.signed != nil) {
			t.Fatalf("format %d with a signed text: %t", e.Version, e.signed != nil)
		}
	})
}
