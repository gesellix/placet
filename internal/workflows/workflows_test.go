package workflows

import (
	"strings"
	"testing"
)

func parse(t *testing.T, path, s string) *File {
	t.Helper()
	f, err := Parse(path, []byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestEvents(t *testing.T) {
	for on, want := range map[string]string{
		"push":                                "push",
		"[push, pull_request]":                "push,pull_request",
		"{push: {tags: [v*]}, release: null}": "push,release",
	} {
		if got := strings.Join(parse(t, "a.yml", "on: "+on+"\n").Events(), ","); got != want {
			t.Errorf("%s: %s", on, got)
		}
	}
}

func TestPermissions(t *testing.T) {
	for name, tc := range map[string]struct {
		file       string
		sets, oidc bool
	}{
		"none":            {"jobs: {a: {}}", false, false},
		"no jobs":         {"on: push", false, false},
		"workflow":        {"permissions: {id-token: write}\njobs: {a: {}}", true, true},
		"write-all":       {"permissions: write-all\njobs: {a: {}}", true, true},
		"job wins":        {"permissions: write-all\njobs: {a: {permissions: {contents: read}}}", true, false},
		"every job":       {"jobs: {a: {permissions: {id-token: write}}, b: {permissions: {}}}", true, true},
		"only one of two": {"jobs: {a: {permissions: {id-token: write}}, b: {}}", false, true},
	} {
		f := parse(t, "a.yml", tc.file)
		if f.SetsPermissions() != tc.sets || f.MayRequestIDToken("a") != tc.oidc {
			t.Errorf("%s: sets %v, id-token %v", name, f.SetsPermissions(), f.MayRequestIDToken("a"))
		}
	}
}

func TestCandidatesNameTheFile(t *testing.T) {
	called := parse(t, ".github/workflows/b.yml", "jobs: {build: {environment: {name: release}}}")
	f := parse(t, ".github/workflows/a.yml", "jobs:\n  x: {uses: ./.github/workflows/b.yml}\n  y: {strategy: {matrix: {os: [a]}}}\n  z: {uses: o/r/.github/workflows/c.yml@v1}\n")
	jobs, remote := f.Candidates(func(p string) *File {
		if p != called.Path {
			t.Errorf("loads %s", p)
		}
		return called
	})
	if len(jobs) != 2 || jobs[0] != (Candidate{ID: "x/build", Shown: "x / build", Environment: "release", File: called.Path, Job: "build"}) || jobs[1].Shown != "" || strings.Join(remote, ",") != "z" {
		t.Fatalf("%+v %v", jobs, remote)
	}
}
