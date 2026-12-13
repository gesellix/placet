package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrepareNeedsIDTokenPermission(t *testing.T) {
	shm := t.TempDir()
	env := &Env{
		Getenv: func(k string) string { return map[string]string{"GITHUB_JOB": "sign"}[k] },
		Out:    &bytes.Buffer{},
		ShmDir: shm,
	}
	_, err := Prepare(context.Background(), env, []string{"k"})
	if err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Fatalf("got %v", err)
	}
	// The ephemeral key written before the failure is gone.
	if entries, _ := os.ReadDir(shm); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
}

func TestOwnCheckRunID(t *testing.T) {
	tok := func(claims string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
	}
	if id, err := ownCheckRunID(tok(`{"check_run_id":"555"}`)); err != nil || id != "555" {
		t.Fatalf("%q %v", id, err)
	}
	for _, claims := range []string{`{}`, `{"check_run_id":"5x"}`, `not json`} {
		if _, err := ownCheckRunID(tok(claims)); err == nil {
			t.Errorf("accepted %s", claims)
		}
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
	dir := filepath.Join(t.TempDir(), "placet-x")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := &Env{Getenv: func(string) string { return "" }, Out: &bytes.Buffer{}}
	if _, err := Wait(context.Background(), env, WaitOptions{Dir: dir}); err == nil {
		t.Fatal("accepted a directory without the marker")
	}
	if _, err := Wait(context.Background(), env, WaitOptions{Dir: t.TempDir()}); err == nil {
		t.Fatal("accepted a directory without the prefix")
	}
}

func TestBaseDirFallsBackToRunnerTemp(t *testing.T) {
	tmp := t.TempDir()
	var out bytes.Buffer
	vars := map[string]string{"RUNNER_TEMP": tmp}
	env := &Env{Getenv: func(k string) string { return vars[k] }, Out: &out, ShmDir: filepath.Join(t.TempDir(), "no-shm")}
	dir, err := env.baseDir()
	if err != nil || dir != tmp || !strings.Contains(out.String(), "::warning::no memory-backed storage") {
		t.Fatalf("%q %v %q", dir, err, out.String())
	}
	vars = map[string]string{}
	if _, err := env.baseDir(); err == nil || !strings.Contains(err.Error(), "nor RUNNER_TEMP is available") {
		t.Fatalf("got %v", err)
	}
	shm := t.TempDir()
	env.ShmDir = shm
	if dir, err := env.baseDir(); err != nil || dir != shm {
		t.Fatalf("%q %v", dir, err)
	}
}

func TestPollIntervalSlowsDown(t *testing.T) {
	for _, tc := range []struct {
		base, waited, want time.Duration
	}{
		{5 * time.Second, 0, 5 * time.Second},
		{5 * time.Second, 59 * time.Second, 5 * time.Second},
		{5 * time.Second, time.Minute, 15 * time.Second},
		{5 * time.Second, 5 * time.Minute, 30 * time.Second},
		{time.Minute, 10 * time.Minute, time.Minute},
	} {
		if got := pollInterval(tc.base, tc.waited); got != tc.want {
			t.Errorf("pollInterval(%s, %s) = %s, want %s", tc.base, tc.waited, got, tc.want)
		}
	}
}
