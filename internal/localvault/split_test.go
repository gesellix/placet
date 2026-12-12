package localvault

import (
	"reflect"
	"testing"
)

// Both rules run on every OS: splitCommand takes the rule as a parameter.
func TestSplitCommandRules(t *testing.T) {
	for _, c := range []struct {
		name  string
		line  string
		posix bool
		want  []string
		fail  bool
	}{
		{"posix escape", `a b\ c`, true, []string{"a", "b c"}, false},
		{"posix quotes", `a "b c" 'd e'`, true, []string{"a", "b c", "d e"}, false},
		{"posix backslash in double quotes", `a "b\"c\\d"`, true, []string{"a", `b"c\d`}, false},
		{"posix trailing backslash", `a b\`, true, nil, true},
		{"windows path", `tool C:\Secrets\release.kdbx`, false, []string{"tool", `C:\Secrets\release.kdbx`}, false},
		{"windows quoted path", `tool "C:\My Secrets\release.kdbx"`, false, []string{"tool", `C:\My Secrets\release.kdbx`}, false},
		{"windows path ends with a backslash in quotes", `tool "C:\dir\" x`, false, []string{"tool", `C:\dir\`, "x"}, false},
		{"windows single quotes protect a double quote", `tool '"x"'`, false, []string{"tool", `"x"`}, false},
		{"windows trailing backslash", `tool C:\`, false, []string{"tool", `C:\`}, false},
		{"windows unterminated quote", `tool "C:\x`, false, nil, true},
	} {
		got, _, err := splitCommand(c.line, c.posix)
		if c.fail {
			if err == nil {
				t.Errorf("%s: no error, got %q", c.name, got)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
}
