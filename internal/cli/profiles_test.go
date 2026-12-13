package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
}
