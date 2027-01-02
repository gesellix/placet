package localvault

import (
	"bytes"
	"os"
	"slices"
	"testing"
)

// FuzzParse: nothing panics, and every secret of an accepted file has a command.
func FuzzParse(f *testing.F) {
	b, err := os.ReadFile("../compat/testdata/vaults/1/vaults")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add([]byte("format: 1\n[vault a]\ntype: command\nsecret a: ''\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		for _, name := range s.Names() {
			if len(s.Find(name)) == 0 {
				t.Fatalf("the secret %q is listed but not found", name)
			}
		}
	})
}

// FuzzCommand: the words of a command stay the same when they are written and
// read again. Otherwise another command would run than the one given.
func FuzzCommand(f *testing.F) {
	for _, line := range []string{`pwdmgr get --entry "Android keystore"`, `a 'b c' d\ e ~/f`, `""`, `~`, `C:\x "a'b"`, `"a`, `\`} {
		f.Add(line, true)
		f.Add(line, false)
	}
	f.Fuzz(func(t *testing.T, line string, posix bool) {
		words, tilde, err := splitCommand(line, posix)
		if err != nil {
			return
		}
		if len(words) != len(tilde) {
			t.Fatalf("%d words, %d marks", len(words), len(tilde))
		}
		joined, err := joinCommand(words, posix)
		if err != nil {
			return // refused, not changed
		}
		again, _, err := splitCommand(joined, posix)
		if err != nil || !slices.Equal(again, words) {
			t.Fatalf("%q has the words %q, written as %q they are %q, %v", line, words, joined, again, err)
		}
	})
}
