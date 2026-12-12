package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sums(fill string) map[string]string {
	m := map[string]string{}
	for _, t := range Targets {
		m[t.Asset()] = strings.Repeat(fill, 64)
	}
	return m
}

func TestRecordAndCheck(t *testing.T) {
	r, err := ParseReleases([]byte(`{"format":1,"repository":"o/r","default":"","releases":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Check("v0.1.0", sums("a")); err == nil || !strings.Contains(err.Error(), "not recorded") {
		t.Fatalf("check of an unrecorded version: %v", err)
	}
	if err := r.Record("v0.1.0", sums("a")); err != nil {
		t.Fatal(err)
	}
	if r.Default != "v0.1.0" {
		t.Fatalf("default %q", r.Default)
	}
	if err := r.Record("v0.1.0", sums("b")); err == nil {
		t.Fatal("re-recorded a version")
	}
	incomplete := sums("c")
	delete(incomplete, "release-it-windows-arm64.exe")
	if err := r.Record("v0.2.0", incomplete); err == nil {
		t.Fatal("recorded without all assets")
	}
	if err := r.Check("v0.1.0", sums("a")); err != nil {
		t.Fatal(err)
	}
	changed := sums("a")
	changed["release-it-linux-amd64"] = strings.Repeat("f", 64)
	if err := r.Check("v0.1.0", changed); err == nil || !strings.Contains(err.Error(), "release-it-linux-amd64") {
		t.Fatalf("check of a changed binary: %v", err)
	}

	again, err := ParseReleases(r.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Check("v0.1.0", sums("a")); err != nil || again.Default != "v0.1.0" {
		t.Fatalf("round trip: %v, default %q", err, again.Default)
	}
}

func TestParseReleasesErrors(t *testing.T) {
	for _, in := range []string{
		`{"format":2,"repository":"o/r","default":"","releases":{}}`,
		`{"format":1,"repository":"","default":"","releases":{}}`,
		`{"format":1,"repository":"o/r","default":"v1.0.0","releases":{}}`,
		`{"format":1,"repository":"o/r","default":"","releases":{},"extra":1}`,
		`not json`,
	} {
		if _, err := ParseReleases([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}

func TestValidateVersion(t *testing.T) {
	for _, v := range []string{"v0.1.0", "v1.20.3", "v1.0.0-rc.1"} {
		if err := ValidateVersion(v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for _, v := range []string{"", "0.1.0", "v1.0", "v01.0.0", "v1.0.0 ", "v1.0.0/../x", "source"} {
		if err := ValidateVersion(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestGoVersion(t *testing.T) {
	v, err := GoVersion([]byte("module m\n\ngo 1.27.5\n\nrequire x v1\n"))
	if err != nil || v != "1.27.5" {
		t.Fatalf("%q %v", v, err)
	}
	if _, err := GoVersion([]byte("module m\n")); err == nil {
		t.Fatal("no error without a go line")
	}
}

func TestSumsFile(t *testing.T) {
	got := string(SumsFile(map[string]string{"b": "22", "a": "11"}))
	if got != "11  a\n22  b\n" {
		t.Fatalf("%q", got)
	}
}

func TestAssetNames(t *testing.T) {
	seen := map[string]bool{}
	for _, tg := range Targets {
		a := tg.Asset()
		if seen[a] {
			t.Fatalf("duplicate %s", a)
		}
		seen[a] = true
	}
	if !seen["release-it-windows-amd64.exe"] || !seen["release-it-linux-amd64"] {
		t.Fatalf("names %v", seen)
	}
}

// The committed releases file must parse, and its default must be recorded.
func TestCommittedReleasesFile(t *testing.T) {
	data, err := readRepoFile("setup/releases.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseReleases(data)
	if err != nil {
		t.Fatal(err)
	}
	for v, s := range r.Releases {
		if err := ValidateVersion(v); err != nil {
			t.Error(err)
		}
		if err := complete(s); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func readRepoFile(p string) ([]byte, error) {
	return os.ReadFile(filepath.Join("..", "..", p))
}

func TestExtract(t *testing.T) {
	tarOf := func(entries ...tar.Header) *bytes.Buffer {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range entries {
			h.Size = int64(len(h.Name))
			if h.Typeflag != tar.TypeReg {
				h.Size = 0
			}
			if err := w.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Size > 0 {
				_, _ = w.Write([]byte(h.Name))
			}
		}
		_ = w.Close()
		return &b
	}
	dir := t.TempDir()
	err := extract(tarOf(
		tar.Header{Name: "cmd/", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "cmd/main.go", Typeflag: tar.TypeReg, Mode: 0o644},
		tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
	), dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "cmd", "main.go")); err != nil || string(b) != "cmd/main.go" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "link")); !os.IsNotExist(err) {
		t.Fatal("extracted a symlink")
	}
	for _, name := range []string{"../evil", "/abs"} {
		if err := extract(tarOf(tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}), t.TempDir()); err == nil {
			t.Errorf("extracted %q", name)
		}
	}
}
