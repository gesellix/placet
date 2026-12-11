package runner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareNeedsIDTokenPermission(t *testing.T) {
	env := &Env{
		Getenv: func(k string) string { return map[string]string{"GITHUB_JOB": "sign"}[k] },
		Out:    &bytes.Buffer{},
		ShmDir: t.TempDir(),
	}
	_, err := Prepare(context.Background(), env, "", []string{"k"})
	if err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Fatalf("got %v", err)
	}
}

func TestPrepareRejectsBadJob(t *testing.T) {
	env := &Env{Getenv: func(string) string { return "" }, Out: &bytes.Buffer{}, ShmDir: t.TempDir()}
	if _, err := Prepare(context.Background(), env, "a/b", []string{"k"}); err == nil {
		t.Fatal("accepted a job name with a slash")
	}
}

func TestMask(t *testing.T) {
	var out bytes.Buffer
	mask(&out, []byte("line one\r\n\n  \n100%\n"))
	mask(&out, []byte{0xff, 0xfe})
	if out.String() != "::add-mask::line one\n::add-mask::100%25\n" {
		t.Fatalf("%q", out.String())
	}
}

func TestWaitRefusesForeignDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "release-it-x")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := &Env{Getenv: func(string) string { return "" }, Out: &bytes.Buffer{}}
	if _, err := Wait(context.Background(), env, dir, 0, 0); err == nil {
		t.Fatal("accepted a directory without the marker")
	}
	if _, err := Wait(context.Background(), env, t.TempDir(), 0, 0); err == nil {
		t.Fatal("accepted a directory without the prefix")
	}
}
