package sections

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	var got []string
	f := Format{
		What: "test file", MaxVersion: 2, SectionHint: "[thing]",
		Section: func(h string) error { got = append(got, "["+h+"]"); return nil },
		Set:     func(k, v string) error { got = append(got, k+"="+v); return nil },
	}
	v, err := f.Parse(strings.NewReader("# head\nformat: 2\n\n[ a b ]\n  key :  some value \n# c\n[c]\nx: y:z\n"))
	if err != nil || v != 2 || strings.Join(got, "|") != "[a b]|key=some value|[c]|x=y:z" {
		t.Fatalf("%d %v %q", v, err, got)
	}

	for in, want := range map[string]string{
		"":                       "not a test file: no format line",
		"[a]\n":                  `line 1: expected "format: 2" first`,
		"format: x\n":            `line 1: invalid format version "x"`,
		"format: 3\n":            "line 1: format 3 is newer than this placet supports (2), update placet",
		"format: 1\nk: v\n":      "line 2: settings must follow a [thing] line",
		"format: 1\n[a\n":        `line 2: malformed section line "[a"`,
		"format: 1\n[a]\nnone\n": `line 3: expected "key: value"`,
		"format: 1\n[bad]\n":     "line 2: refused",
	} {
		f.Section = func(h string) error {
			if h == "bad" {
				return errors.New("refused")
			}
			return nil
		}
		if _, err := f.Parse(strings.NewReader(in)); err == nil || err.Error() != want {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
	}
}
