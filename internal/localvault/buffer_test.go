package localvault

import (
	"bytes"
	"io"
	"testing"
)

// When the buffer grows, the old backing array is wiped.
func TestSecretBufferWipesOldArrays(t *testing.T) {
	var s secretBuffer
	secret := bytes.Repeat([]byte("s3cret"), 1500) // 9000 bytes: several growths
	var old [][]byte
	r := &recordingReader{data: secret, chunk: 1000, onRead: func([]byte) { old = append(old, s.b[:cap(s.b)]) }}
	over, err := s.readFrom(r, 1<<20)
	if err != nil || over {
		t.Fatalf("%v %v", over, err)
	}
	if !bytes.Equal(s.b, secret) {
		t.Fatal("content differs")
	}
	// Every array but the current one holds no byte of the secret.
	for i, b := range old {
		if len(b) > 0 && &b[0] == &s.b[0] {
			continue
		}
		if bytes.ContainsAny(b, "s3cret") {
			t.Fatalf("array %d was not wiped", i)
		}
	}
	s.wipe()
}

func TestSecretBufferLimit(t *testing.T) {
	var s secretBuffer
	r := &recordingReader{data: bytes.Repeat([]byte("x"), 5000), chunk: 700}
	over, err := s.readFrom(r, 1000)
	if err != nil || !over {
		t.Fatalf("%v %v", over, err)
	}
	s.wipe()
}

type recordingReader struct {
	data   []byte
	chunk  int
	onRead func([]byte)
}

func (r *recordingReader) Read(p []byte) (int, error) {
	if r.onRead != nil {
		r.onRead(p)
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.chunk, len(r.data))
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}
