package profiles

import (
	"strings"
	"testing"
)

const example = `# delivery profiles
format: 1

[android]
workflow:    .github/workflows/android.yml
job:         build-apk
environment: release
ref:         refs/tags/v*
secrets:     android-keystore android-keystore-password

[ios]
workflow:    .github/workflows/ios.yml
job:         build-ipa
environment: release
ref:         refs/tags/v* refs/heads/main
secrets:     ios-p12 ios-p12-password
secrets:     apple-api-key
`

func TestParse(t *testing.T) {
	s, err := Parse(strings.NewReader(example))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Profiles()) != 2 {
		t.Fatalf("%d profiles", len(s.Profiles()))
	}
	m := s.Match(".github/workflows/ios.yml", "build-ipa")
	if len(m) != 1 {
		t.Fatalf("ios: %d matches", len(m))
	}
	p := m[0]
	if len(p.Refs) != 2 || len(p.Secrets) != 3 || !p.Allows("apple-api-key") || p.Allows("android-keystore") {
		t.Fatalf("%+v", p)
	}
	if len(s.Match(".github/workflows/ios.yml", "build-apk")) != 0 {
		t.Fatal("found a job of another workflow")
	}
	if strings.Join(s.Workflows(), ",") != ".github/workflows/android.yml,.github/workflows/ios.yml" {
		t.Fatalf("workflows %v", s.Workflows())
	}
}

func TestParseErrors(t *testing.T) {
	base := "format: 1\n[a]\nworkflow: .github/workflows/r.yml\njob: sign\nenvironment: release\nref: refs/tags/v*\nsecrets: k\n"
	cases := map[string]string{
		"no format":        strings.TrimPrefix(base, "format: 1\n"),
		"newer format":     strings.Replace(base, "format: 1", "format: 2", 1),
		"no profiles":      "format: 1\n",
		"setting first":    "format: 1\njob: x\n",
		"bad name":         strings.Replace(base, "[a]", "[A b]", 1),
		"unclosed":         strings.Replace(base, "[a]", "[a", 1),
		"duplicate name":   base + strings.TrimPrefix(base, "format: 1\n"),
		"same job twice":   base + strings.Replace(strings.TrimPrefix(base, "format: 1\n"), "[a]", "[b]", 1),
		"unknown key":      base + "colour: blue\n",
		"workflow outside": strings.Replace(base, ".github/workflows/r.yml", "r.yml", 1),
		"workflow dotdot":  strings.Replace(base, ".github/workflows/r.yml", ".github/workflows/../x.yml", 1),
		"control in job":   strings.Replace(base, "job: sign", "job: a\x01b", 1),
		"long job":         strings.Replace(base, "job: sign", "job: "+strings.Repeat("x", 201), 1),
		"protected twice":  base + "protected-ref: true\nprotected-ref: false\n",
		"protected value":  base + "protected-ref: yes\n",
		"job twice":        base + "job: other\n",
		"no environment":   strings.Replace(base, "environment: release\n", "", 1),
		"no ref":           strings.Replace(base, "ref: refs/tags/v*\n", "", 1),
		"bad ref":          strings.Replace(base, "refs/tags/v*", "v*", 1),
		"bad pattern":      strings.Replace(base, "refs/tags/v*", "refs/tags/[", 1),
		"no secrets":       strings.Replace(base, "secrets: k\n", "", 1),
		"bad secret":       strings.Replace(base, "secrets: k", "secrets: K", 1),
		"secret twice":     strings.Replace(base, "secrets: k", "secrets: k k", 1),
		"empty value":      base + "secrets:\n",
		"no colon":         base + "secrets k2\n",
		"old format line":  strings.Replace(base, "format: 1", "format 1", 1),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(in)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestJobPatterns(t *testing.T) {
	in := `format: 1

[sign]
workflow:      .github/workflows/r.yml
job:           sign (*)
environment:   release
ref:           refs/tags/v*
secrets:       k
protected-ref: false

[publish]
workflow:    .github/workflows/r.yml
job:         Publish to the store
environment: release
ref:         refs/tags/v*
secrets:     k

[any]
workflow:    .github/workflows/other.yml
job:         *
environment: release
ref:         refs/tags/v*
secrets:     k
`
	s, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"sign (arm64)":          "sign",
		"sign (linux/amd64, 1)": "sign",
		"sign":                  "",
		"sign (":                "",
		"Publish to the store":  "publish",
		"publish to the store":  "",
	}
	for job, want := range cases {
		m := s.Match(".github/workflows/r.yml", job)
		got := ""
		if len(m) == 1 {
			got = m[0].Name
		}
		if len(m) > 1 || got != want {
			t.Errorf("%q: got %v, want %q", job, m, want)
		}
	}
	if len(s.Match(".github/workflows/other.yml", "anything at all")) != 1 {
		t.Error("* did not match")
	}

	byName := map[string]*Profile{}
	for _, p := range s.Profiles() {
		byName[p.Name] = p
	}
	if byName["sign"].RequireProtectedRef {
		t.Error("protected-ref: false ignored")
	}
	if byName["publish"].RequireProtectedRef != DefaultRequireProtectedRef {
		t.Error("default not applied")
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"a*c", "abbbc", true},
		{"a*c", "abbbd", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"*b*b*", "abxbz", true},
		{"[x]", "[x]", true},
		{"a\\b", "a\\b", true},
		{"build (*)", "build (ubuntu, 1)", true},
	}
	for _, c := range cases {
		if got := glob(c.pattern, c.name); got != c.want {
			t.Errorf("glob(%q, %q) = %v", c.pattern, c.name, got)
		}
	}
}
