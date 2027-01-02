package maintainers

import (
	"bytes"
	"os"
	"testing"
)

// FuzzParse: the list comes from pull requests. What is accepted is the same
// list after being written.
func FuzzParse(f *testing.F) {
	for _, v := range []string{"1", "2"} {
		b, err := os.ReadFile("../compat/testdata/maintainers/" + v + "/maintainers")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte("format: 2\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := Parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		written := l.Marshal()
		again, err := Parse(bytes.NewReader(written))
		if err != nil {
			t.Fatalf("the written list does not parse: %v\n%s", err, written)
		}
		if len(again.Entries()) != len(l.Entries()) || !bytes.Equal(again.Marshal(), written) {
			t.Fatalf("the list changed by being written:\n%s\n%s", data, written)
		}
		for _, m := range l.Entries() {
			if _, ok := again.Find(m.Login); !ok {
				t.Fatalf("%q is gone after being written", m.Login)
			}
		}
	})
}
