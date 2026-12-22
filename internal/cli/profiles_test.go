package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/profiles"
)

func TestDeliveryTemplateParses(t *testing.T) {
	if _, err := profiles.Parse(strings.NewReader(deliveryTemplate)); err != nil {
		t.Fatal(err)
	}
}

const checkedWorkflow = `on: push
jobs:
  build:
    runs-on: ubuntu-latest
  sign:
    environment: release
    runs-on: ubuntu-latest
  publish:
    name: Publish
    environment:
      name: staging
  legs:
    strategy:
      matrix:
        os: [a, b]
`

func TestProfilesCheck(t *testing.T) {
	alice := newUser(t, "alice", t.TempDir())
	alice.answer(pass, pass)
	alice.mustRun("", "keygen")
	out := alice.mustRun("", "init")
	if !strings.Contains(out, "placet profiles check") || !strings.Contains(out, "[release]") {
		t.Fatalf("init does not point to the delivery file: %s", out)
	}
	if _, err := alice.run("", "profiles", "check", "--repo", "o/r"); err == nil || !strings.Contains(err.Error(), "for example:\n\nformat: 1") {
		t.Fatalf("got %v", err)
	}
	alice.answer(pass)
	alice.mustRun("v", "vault", "add", "t")

	write := func(profile string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(alice.repo, ConfigDir, "delivery"), []byte("format: 1\n\n"+profile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	alice.gh.files = map[string]string{".github/workflows/release.yml": checkedWorkflow}
	alice.gh.envs = map[string]bool{"release": true}

	write("[ok]\nworkflow: .github/workflows/release.yml\njob: sign\nenvironment: release\nref: refs/tags/v*\nsecrets: t\n")
	out = alice.mustRun("", "profiles", "check", "--repo", "o/r")
	for _, want := range []string{"ok       workflow .github/workflows/release.yml exists", `ok       job "sign" uses environment release`, "ok       environment release exists", "ok       secret t is in the repository vault", "1 profile(s) fine."} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}

	write(`[bad]
workflow: .github/workflows/release.yml
job: Publish
environment: release
ref: refs/tags/v*
secrets: t missing

[gone]
workflow: .github/workflows/gone.yml
job: x
environment: nowhere
ref: refs/tags/v*
secrets: t
`)
	out, err := alice.run("", "profiles", "check", "--repo", "o/r")
	if err == nil || !strings.Contains(err.Error(), "3 problem(s)") {
		t.Fatalf("got %v\n%s", err, out)
	}
	for _, want := range []string{
		`error    job "Publish" uses environment staging, the profile names release`,
		"warning  secret missing is in neither the repository vault nor your local vaults",
		"error    workflow .github/workflows/gone.yml does not exist on the default branch of o/r",
		"error    environment nowhere does not exist in o/r",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}

	write("[matrix]\nworkflow: .github/workflows/release.yml\njob: legs (*)\nenvironment: release\nref: refs/tags/v*\nsecrets: t\n")
	out = alice.mustRun("", "profiles", "check", "--repo", "o/r")
	if !strings.Contains(out, "warning  no job name fits \"legs (*)\" for sure; jobs legs have names from a matrix") {
		t.Fatalf("%s", out)
	}

	// A job of a called workflow: GitHub names it "<caller> / <called>".
	alice.gh.files = map[string]string{
		".github/workflows/release.yml": `on: push
jobs:
  android:
    uses: ./.github/workflows/android.yml
  docs:
    uses: ./.github/workflows/gone.yml
`,
		".github/workflows/android.yml": `on: workflow_call
jobs:
  build-apk:
    environment: release
  upload:
    name: Upload
    environment: staging
`,
	}
	write("[called]\nworkflow: .github/workflows/release.yml\njob: android / build-apk\nenvironment: release\nref: refs/tags/v*\nsecrets: t\n")
	out, err = alice.run("", "profiles", "check", "--repo", "o/r")
	if err == nil || !strings.Contains(err.Error(), "1 problem(s)") {
		t.Fatalf("got %v\n%s", err, out)
	}
	for _, want := range []string{
		`ok       job "android / build-apk" uses environment release`,
		"error    workflow .github/workflows/gone.yml does not exist on the default branch of o/r",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	write("[called]\nworkflow: .github/workflows/release.yml\njob: android / Upload\nenvironment: release\nref: refs/tags/v*\nsecrets: t\n")
	out, _ = alice.run("", "profiles", "check", "--repo", "o/r")
	if !strings.Contains(out, `error    job "android / Upload" uses environment staging, the profile names release`) {
		t.Errorf("%s", out)
	}

	// A workflow of another repository cannot be read: a warning, not an error.
	alice.gh.files = map[string]string{".github/workflows/release.yml": `on: push
jobs:
  sign:
    uses: other/repo/.github/workflows/sign.yml@v1
`}
	write("[remote]\nworkflow: .github/workflows/release.yml\njob: sign / build\nenvironment: release\nref: refs/tags/v*\nsecrets: t\n")
	out = alice.mustRun("", "profiles", "check", "--repo", "o/r")
	if !strings.Contains(out, `warning  no job name fits "sign / build" for sure; jobs sign call workflows of other repositories`) {
		t.Errorf("%s", out)
	}
}

func TestProfilesCheckOverlapsAndSeveralJobs(t *testing.T) {
	alice := newDeliverUser(t)
	vaults := filepath.Join(t.TempDir(), "vaults")
	t.Setenv(localvault.EnvPath, vaults)
	if err := os.WriteFile(vaults, []byte("format: 1\n[vault one]\ntype: command\nsecret twice: pass a\n[vault two]\ntype: command\nsecret twice: pass b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alice.gh.files = map[string]string{".github/workflows/release.yml": `on: push
jobs:
  sign-a:
    environment: release
  sign-b:
    environment: staging
  sign-c:
    runs-on: x
`}
	alice.gh.envs = map[string]bool{"release": true}
	const section = "workflow: .github/workflows/release.yml\nenvironment: release\nref: refs/tags/v*\n"
	check := func(profiles string) (string, error) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(alice.repo, ConfigDir, "delivery"), []byte("format: 1\n\n"+profiles), 0o600); err != nil {
			t.Fatal(err)
		}
		return alice.run("", "profiles", "check", "--repo", "o/r")
	}

	out, err := check("[all]\n" + section + "job: sign-*\nsecrets: t\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{`ok       job "sign-a"`, `warning  job "sign-b" uses environment staging`, `warning  job "sign-c" has no environment`} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}

	out, err = check("[all]\n" + section + "job: sign-*\nsecrets: t\n\n[one]\n" + section + "job: sign-a\nsecrets: twice\n")
	if err == nil {
		t.Fatalf("no problem found:\n%s", out)
	}
	for _, want := range []string{
		`error    job "sign-a" fits several profiles ([all], [one])`,
		"error    secret twice is in several of your local vaults (one, two)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}
