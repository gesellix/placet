package github

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cli/go-gh/v2/pkg/api"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFileFromZip(t *testing.T) {
	data := zipOf(t, map[string]string{"other.json": "x", "request.json": "{}"})
	if b, err := fileFromZip(data, "request.json"); err != nil || string(b) != "{}" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := fileFromZip(data, "missing.json"); !errors.Is(err, ErrBadArtifact) || !strings.Contains(err.Error(), "holds no missing.json") {
		t.Fatalf("got %v", err)
	}
	if _, err := fileFromZip([]byte("not a zip"), "request.json"); !errors.Is(err, ErrBadArtifact) {
		t.Fatalf("got %v", err)
	}
	// A declared size beyond the limit is refused before reading.
	crafted := setUncompressedSize(t, zipOf(t, map[string]string{"request.json": "{}"}), maxDownload+1)
	if _, err := fileFromZip(crafted, "request.json"); !errors.Is(err, ErrBadArtifact) || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

// setUncompressedSize rewrites the uncompressed size of the only file in
// the zip's central directory.
func setUncompressedSize(t *testing.T, data []byte, size uint64) []byte {
	t.Helper()
	out := append([]byte(nil), data...)
	i := bytes.Index(out, []byte{'P', 'K', 1, 2}) // central directory header
	if i < 0 || size > 0xffffffff {
		t.Fatal("no central directory or size too big for the test")
	}
	off := i + 24 // uncompressed size field
	out[off], out[off+1], out[off+2], out[off+3] = byte(size), byte(size>>8), byte(size>>16), byte(size>>24)
	return out
}

// jsonRoutes answers GET requests by path with JSON bodies.
type jsonRoutes map[string]struct {
	status int
	body   string
}

func (r jsonRoutes) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, ok := r[req.URL.Path]
	if !ok {
		resp.status, resp.body = http.StatusNotFound, `{"message": "Not Found"}`
	}
	return &http.Response{StatusCode: resp.status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(resp.body)), Request: req}, nil
}

func routedClient(t *testing.T, r jsonRoutes) *Client {
	t.Helper()
	rest, err := api.NewRESTClient(api.ClientOptions{Host: "github.com", AuthToken: "test", Transport: r})
	if err != nil {
		t.Fatal(err)
	}
	return &Client{rest: rest}
}

func TestRefBlob(t *testing.T) {
	const ref = "/repos/o/r/git/ref/placet/1-1-2"
	const blob = "/repos/o/r/git/blobs/abc"
	payload := base64.StdEncoding.EncodeToString([]byte("ciphertext"))
	wrapped := payload[:4] + `\n` + payload[4:]
	for name, tc := range map[string]struct {
		r         jsonRoutes
		found     bool
		data, err string
	}{
		"absent":   {jsonRoutes{}, false, "", ""},
		"blob":     {jsonRoutes{ref: {200, `{"object": {"type": "blob", "sha": "abc"}}`}, blob: {200, `{"content": "` + wrapped + `", "encoding": "base64", "size": 10}`}}, true, "ciphertext", ""},
		"commit":   {jsonRoutes{ref: {200, `{"object": {"type": "commit", "sha": "abc"}}`}}, true, "", "points at a commit, not a blob"},
		"encoding": {jsonRoutes{ref: {200, `{"object": {"type": "blob", "sha": "abc"}}`}, blob: {200, `{"content": "x", "encoding": "utf-8", "size": 1}`}}, true, "", `blob encoding "utf-8"`},
		"size":     {jsonRoutes{ref: {200, `{"object": {"type": "blob", "sha": "abc"}}`}, blob: {200, `{"content": "", "encoding": "base64", "size": 67108865}`}}, true, "", "payload too large"},
		"base64":   {jsonRoutes{ref: {200, `{"object": {"type": "blob", "sha": "abc"}}`}, blob: {200, `{"content": "!!", "encoding": "base64", "size": 2}`}}, true, "", "blob content"},
	} {
		t.Run(name, func(t *testing.T) {
			data, found, err := routedClient(t, tc.r).RefBlob(testRepo, "placet/1-1-2")
			if found != tc.found || string(data) != tc.data {
				t.Fatalf("found %v data %q err %v", found, data, err)
			}
			if (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("got %v, want %q", err, tc.err)
			}
		})
	}
}

func TestRolePrefersRoleName(t *testing.T) {
	const path = "/repos/o/r/collaborators/alice/permission"
	for body, want := range map[string]string{
		`{"permission": "admin", "role_name": "maintain"}`: "maintain",
		`{"permission": "write", "role_name": ""}`:         "write",
		`{"permission": "read", "role_name": "releaser"}`:  "releaser",
	} {
		role, err := routedClient(t, jsonRoutes{path: {200, body}}).Role(testRepo, "alice")
		if err != nil || role != want {
			t.Errorf("%s: %q %v", body, role, err)
		}
	}
}

func TestTagCommit(t *testing.T) {
	const path = "/repos/o/r/commits/refs/tags/v1.2.3"
	sha, err := routedClient(t, jsonRoutes{path: {200, `{"sha": "abc123"}`}}).TagCommit(testRepo, "v1.2.3")
	if err != nil || sha != "abc123" {
		t.Fatalf("%q %v", sha, err)
	}
	if _, err := routedClient(t, jsonRoutes{path: {200, `{}`}}).TagCommit(testRepo, "v1.2.3"); err == nil || !strings.Contains(err.Error(), "no commit for tag v1.2.3") {
		t.Fatalf("got %v", err)
	}
	if _, err := routedClient(t, jsonRoutes{}).TagCommit(testRepo, "v1.2.3"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("got %v", err)
	}
}

func TestCommitTags(t *testing.T) {
	const path = "/repos/o/r/tags"
	body := `[{"name": "v2", "commit": {"sha": "abc"}}, {"name": "v1", "commit": {"sha": "old"}}, {"name": "also", "commit": {"sha": "abc"}}]`
	tags, err := routedClient(t, jsonRoutes{path: {200, body}}).CommitTags(testRepo, "abc")
	if err != nil || strings.Join(tags, ",") != "v2,also" {
		t.Fatalf("%q %v", tags, err)
	}
	if tags, err := routedClient(t, jsonRoutes{path: {200, `[]`}}).CommitTags(testRepo, "abc"); err != nil || len(tags) != 0 {
		t.Fatalf("%q %v", tags, err)
	}
	if _, err := routedClient(t, jsonRoutes{}).CommitTags(testRepo, "abc"); err == nil {
		t.Fatal("no error")
	}
}
