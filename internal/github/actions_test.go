package github

import "testing"

func TestRepoPath(t *testing.T) {
	r := Repo{Owner: "o", Name: "r"}
	cases := map[string]string{
		repoPath(r, ""):                                     "repos/o/r",
		repoPath(r, "actions/runs/%d", 5):                   "repos/o/r/actions/runs/5",
		repoPath(Repo{Owner: "o", Name: "a b"}, "git/refs"): "repos/o/a%20b/git/refs",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
