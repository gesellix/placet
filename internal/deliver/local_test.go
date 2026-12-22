package deliver_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/delivery"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/localvault/fakecmd"
	"github.com/gesellix/placet/internal/runner"
	"github.com/gesellix/placet/internal/signing"
)

func TestMain(m *testing.M) {
	fakecmd.Serve()
	identity.UseFastKDFForTests()
	os.Exit(m.Run())
}

// localSetup is a delivery whose secrets can come from local vaults. The
// repository vault holds only "other" afterwards.
type localSetup struct {
	*setup
	exe, log string
	asked    map[string]int
	deps     deliver.Deps
	unlocked int // the age identity, for secrets from the repository vault
	signed   int // the signing key, for the payload
	confirms []string
	// atConfirm records the fake command calls and prompts when the
	// maintainer was asked to confirm.
	callsAtConfirm, promptsAtConfirm int
}

func newLocalSetup(t *testing.T, vaultsFile string, repoSecrets ...string) *localSetup {
	t.Helper()
	l := &localSetup{setup: newSetup(t), asked: map[string]int{}}
	l.exe, l.log = fakecmd.Setup(t)
	for _, n := range []string{"keystore", "keystore-password"} {
		keep := false
		for _, r := range repoSecrets {
			keep = keep || r == n
		}
		if !keep {
			if err := l.vault.Remove(n); err != nil {
				t.Fatal(err)
			}
		}
	}
	set, err := localvault.Parse(strings.NewReader(strings.ReplaceAll(vaultsFile, "{exe}", l.exe)))
	if err != nil {
		t.Fatal(err)
	}
	l.deps = l.setup.deps(t)
	l.deps.Local = set
	l.deps.Commands = &localvault.Runner{
		Stderr: &bytes.Buffer{},
		Prompt: func(p string) ([]byte, error) {
			l.asked[p]++
			return []byte(strings.TrimSuffix(strings.TrimPrefix(p, "Password of "), ": ")), nil
		},
	}
	l.deps.Identity = func() (age.Identity, error) { l.unlocked++; return l.identity, nil }
	l.deps.Signer = func() (signing.Signer, error) { l.signed++; return l.signer, nil }
	l.deps.Confirm = func(q string) (bool, error) {
		l.confirms = append(l.confirms, q)
		l.callsAtConfirm = len(fakecmd.Calls(t, l.log))
		for _, n := range l.asked {
			l.promptsAtConfirm += n
		}
		return true, nil
	}
	return l
}

// run delivers and plays the runner side; it returns the received secrets.
func (l *localSetup) run(t *testing.T, secrets ...string) map[string][]byte {
	t.Helper()
	prep := l.prepare(t, secrets...)
	var (
		wg      sync.WaitGroup
		res     *runner.WaitResult
		waitErr error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		res, waitErr = runner.Wait(context.Background(), l.renv, wait(prep.Dir, 5*time.Second))
		if waitErr == nil {
			ack, _ := os.ReadFile(filepath.Join(res.AckDir, delivery.AckFile))
			l.gh.upload(res.Artifact, map[string][]byte{delivery.AckFile: ack})
		}
	}()
	err := deliver.Deliver(context.Background(), l.deps, opts)
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if waitErr != nil {
		t.Fatal(waitErr)
	}
	got := map[string][]byte{}
	for _, n := range secrets {
		b, err := os.ReadFile(filepath.Join(res.SecretsDir, n))
		if err != nil {
			t.Fatal(err)
		}
		got[n] = b
	}
	return got
}

const twoVaults = `format: 1
[vault kdbx]
type: command
passphrase: Password of pw-kdbx
secret keystore: {exe} pass pw-kdbx "binary"
[vault plain]
type: command
secret keystore-password: {exe} hex 70770070770a
`

// Secrets from local vaults need nothing from the repository vault; the
// payload is still signed, with the signing key of the maintainer's
// identity.
func TestDeliverFromLocalVaultsDecryptsNothingFromTheRepository(t *testing.T) {
	l := newLocalSetup(t, twoVaults)
	got := l.run(t, "keystore", "keystore-password")
	if string(got["keystore"]) != "binary" || !bytes.Equal(got["keystore-password"], []byte("pw\x00pw\n")) {
		t.Fatalf("values %q", got)
	}
	if l.unlocked != 0 {
		t.Fatal("the repository vault was used although every secret is local")
	}
	if l.signed != 1 {
		t.Fatalf("payload signed %d times", l.signed)
	}
	if len(l.asked) != 1 || l.asked["Password of pw-kdbx: "] != 1 {
		t.Fatalf("prompts %v", l.asked)
	}
	if got := fakecmd.Calls(t, l.log); len(got) != 2 {
		t.Fatalf("calls %v", got)
	}
}

func TestDeliverLocalCommandsRunAfterConfirmation(t *testing.T) {
	l := newLocalSetup(t, twoVaults)
	l.run(t, "keystore", "keystore-password")
	if len(l.confirms) != 1 {
		t.Fatalf("confirms %v", l.confirms)
	}
	if l.callsAtConfirm != 0 || l.promptsAtConfirm != 0 {
		t.Fatalf("%d commands ran and %d passphrases were asked before the confirmation", l.callsAtConfirm, l.promptsAtConfirm)
	}
}

func TestDeliverDeclinedRunsNothingLocal(t *testing.T) {
	l := newLocalSetup(t, twoVaults)
	l.prepare(t, "keystore", "keystore-password")
	l.deps.Confirm = func(string) (bool, error) { return false, nil }
	if err := deliver.Deliver(context.Background(), l.deps, opts); err == nil {
		t.Fatal("delivered without confirmation")
	}
	if len(fakecmd.Calls(t, l.log)) != 0 || len(l.asked) != 0 || l.unlocked != 0 || l.signed != 0 {
		t.Fatalf("calls %v, prompts %v, unlocked %d, signed %d", fakecmd.Calls(t, l.log), l.asked, l.unlocked, l.signed)
	}
}

func TestDeliverMixedRepositoryAndLocal(t *testing.T) {
	l := newLocalSetup(t, "format: 1\n[vault plain]\ntype: command\nsecret keystore: {exe} text local-keystore\n", "keystore-password")
	got := l.run(t, "keystore", "keystore-password")
	if string(got["keystore"]) != "local-keystore" || string(got["keystore-password"]) != "s3cret pass\n" {
		t.Fatalf("values %q", got)
	}
	if l.unlocked != 1 {
		t.Fatalf("identity unlocked %d times", l.unlocked)
	}
}

func TestDeliverRefusesNameInSeveralVaults(t *testing.T) {
	cases := map[string]struct {
		vaults string
		repo   []string
		want   string
	}{
		"repository and local": {
			vaults: "format: 1\n[vault a]\ntype: command\nsecret keystore: {exe} text x\n",
			repo:   []string{"keystore"},
			want:   "the repository vault, local vault a",
		},
		"two local vaults": {
			vaults: "format: 1\n[vault a]\ntype: command\nsecret keystore: {exe} text x\n[vault b]\ntype: command\nsecret keystore: {exe} text y\n",
			want:   "local vault a, local vault b",
		},
		"in no vault": {
			vaults: "format: 1\n[vault a]\ntype: command\nsecret other-name: {exe} text x\n",
			want:   "is in no vault",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l := newLocalSetup(t, c.vaults, c.repo...)
			l.prepare(t, "keystore")
			err := deliver.Deliver(context.Background(), l.deps, opts)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if len(l.confirms) != 0 || len(fakecmd.Calls(t, l.log)) != 0 || l.unlocked != 0 || len(l.gh.refsEver) != 0 {
				t.Fatal("something ran before the refusal")
			}
		})
	}
}

func TestDeliverFailingLocalCommandDeliversNothing(t *testing.T) {
	l := newLocalSetup(t, "format: 1\n[vault a]\ntype: command\nsecret keystore: {exe} fail\n")
	l.prepare(t, "keystore")
	err := deliver.Deliver(context.Background(), l.deps, opts)
	if err == nil || !strings.Contains(err.Error(), "failed") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "LEAKED") {
		t.Fatal("stdout in the error")
	}
	if len(l.gh.refsEver) != 0 {
		t.Fatalf("published despite the failure: %v", l.gh.refsEver)
	}
}
