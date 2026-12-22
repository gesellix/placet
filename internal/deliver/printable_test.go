package deliver

import "testing"

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\n":   "plain\ttext\n",
		"\x1b[2Jx\r\a":    `\x1b[2Jx\x0d\x07`,
		"c1 \u009b31m":    `c1 \x9b31m`,
		"Größe, 日本, 100%": "Größe, 日本, 100%",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
}
