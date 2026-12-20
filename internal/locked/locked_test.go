package locked

import (
	"bytes"
	"errors"
	"testing"

	"github.com/awnumar/memguard"
)

func TestKeepsAndWipesTheSource(t *testing.T) {
	src := []byte("passphrase\n")
	v := New(src)
	if !bytes.Equal(src, make([]byte, len(src))) {
		t.Fatalf("source not wiped: %q", src)
	}
	if v.Limited() != nil {
		t.Logf("memory not locked here: %v", v.Limited())
	}
	var seen []byte
	if err := v.Open(func(p []byte) error { seen = append(seen, p...); return nil }); err != nil {
		t.Fatal(err)
	}
	if string(seen) != "passphrase\n" {
		t.Fatalf("got %q", seen)
	}
	v.Destroy()
	v.Destroy()
	if err := v.Open(func([]byte) error { t.Fatal("opened"); return nil }); !errors.Is(err, ErrForgotten) {
		t.Fatalf("got %v", err)
	}
	var nilValue *Value
	nilValue.Destroy()
}

// Without locked memory, the value is kept in plain memory, and Limited
// says why.
func TestFallsBackToPlainMemory(t *testing.T) {
	newEnclave = func([]byte) *memguard.Enclave { panic("<memcall> could not acquire lock") }
	t.Cleanup(func() { newEnclave = memguard.NewEnclave })
	src := []byte("x")
	v := New(src)
	if src[0] != 0 || v.Limited() == nil {
		t.Fatalf("source %q, limited %v", src, v.Limited())
	}
	if err := v.Open(func(p []byte) error {
		if string(p) != "x" {
			t.Fatalf("got %q", p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	v.Destroy()
	if err := v.Open(func([]byte) error { return nil }); !errors.Is(err, ErrForgotten) {
		t.Fatal(err)
	}
}

func TestOpenPassesTheError(t *testing.T) {
	v := New([]byte("x"))
	want := errors.New("boom")
	if err := v.Open(func([]byte) error { return want }); !errors.Is(err, want) {
		t.Fatalf("got %v", err)
	}
}
