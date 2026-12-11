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
	p, ok := s.Find(".github/workflows/ios.yml", "build-ipa")
	if !ok {
		t.Fatal("ios not found")
	}
	if len(p.Refs) != 2 || len(p.Secrets) != 3 || !p.Allows("apple-api-key") || p.Allows("android-keystore") {
		t.Fatalf("%+v", p)
	}
	if _, ok := s.Find(".github/workflows/ios.yml", "build-apk"); ok {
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
		"bad job":          strings.Replace(base, "job: sign", "job: a/b", 1),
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
