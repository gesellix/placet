package profiles

import (
	"bytes"
	"os"
	"testing"
	"unicode/utf8"
)

// FuzzParse: whatever the file says, every profile names a workflow, a job and
// its secrets, and nothing that it does not name is allowed.
func FuzzParse(f *testing.F) {
	b, err := os.ReadFile("../compat/testdata/delivery/1/delivery")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b, "sign (arm64)", "refs/tags/v1")
	f.Add([]byte("format: 1\n[a]\nworkflow: .github/workflows/a.yml\njob: *\nsecrets: a\n"), "", "")
	f.Fuzz(func(t *testing.T, data []byte, job, ref string) {
		s, err := Parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		for _, p := range s.Profiles() {
			if p.Workflow == "" || len(p.Secrets) == 0 {
				t.Fatalf("the profile %+v is incomplete", p)
			}
			if p.Allows("") || p.Allows("NOT A NAME") {
				t.Fatalf("the profile %+v allows a secret it does not name", p)
			}
			p.MatchesJob(job)
			p.MatchesRef(ref)
			s.Match(p.Workflow, job)
		}
	})
}

// FuzzGlob compares glob with a simple implementation.
func FuzzGlob(f *testing.F) {
	f.Add("sign (*)", "sign (arm64)")
	f.Add("v?.*", "v1.2")
	f.Add("a*b*c", "abbc")
	f.Add("**", "")
	f.Add("*", "*a")
	f.Fuzz(func(t *testing.T, pattern, name string) {
		if len(pattern) > 20 || len(name) > 40 {
			return // the simple one takes long
		}
		if !utf8.ValidString(pattern) {
			return // refused by validateJobPattern
		}
		if got, want := glob(pattern, name), simpleGlob([]rune(pattern), []rune(name)); got != want {
			t.Fatalf("glob(%q, %q) = %t, want %t", pattern, name, got, want)
		}
	})
}

func simpleGlob(pattern, name []rune) bool {
	switch {
	case len(pattern) == 0:
		return len(name) == 0
	case pattern[0] == '*':
		return simpleGlob(pattern[1:], name) || len(name) > 0 && simpleGlob(pattern, name[1:])
	default:
		return len(name) > 0 && (pattern[0] == '?' || pattern[0] == name[0]) && simpleGlob(pattern[1:], name[1:])
	}
}

func TestJobPatternInvalidUTF8(t *testing.T) {
	if err := validateJobPattern("a\xff"); err == nil {
		t.Error("a pattern that is not valid UTF-8 was accepted")
	}
}
