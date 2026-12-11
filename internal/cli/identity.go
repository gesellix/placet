package cli

import (
	"errors"
	"fmt"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/gesellix/release-it/internal/identity"
)

func newKeygenCommand(env *Env) *cobra.Command {
	return &cobra.Command{
		Use:   "keygen",
		Short: "Create your post-quantum age identity, protected by a passphrase",
		Long: `Create your post-quantum age identity (ML-KEM-768 + X25519), encrypted with
a passphrase, and print its public key. Share the public key with the other
maintainers; keep the passphrase to yourself.

The identity is stored in the user configuration directory, or at
$` + identity.EnvPath + ` if set. An existing identity is never overwritten.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := env.identityPaths()
			if err != nil {
				return err
			}
			pass, err := env.Prompter.ReadSecret(fmt.Sprintf("New passphrase (at least %d characters): ", identity.MinPassphraseLen))
			if err != nil {
				return err
			}
			if len(pass) < identity.MinPassphraseLen {
				return fmt.Errorf("the passphrase must have at least %d characters", identity.MinPassphraseLen)
			}
			again, err := env.Prompter.ReadSecret("Repeat the passphrase: ")
			if err != nil {
				return err
			}
			if pass != again {
				return errors.New("the passphrases differ")
			}
			id, err := identity.Generate(paths, pass)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Identity: %s\n", paths.Identity)
			_, _ = fmt.Fprintf(out, "Public key (also in %s):\n%s\n", paths.Recipient, id.Recipient())
			_, _ = fmt.Fprintln(out, "Losing the passphrase or the identity file means another maintainer must re-add you.")
			return nil
		},
	}
}

func newRecipientCommand(env *Env) *cobra.Command {
	return &cobra.Command{
		Use:   "recipient",
		Short: "Print your public key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := env.identityPaths()
			if err != nil {
				return err
			}
			r, err := identity.LoadRecipient(paths)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), r)
			return nil
		},
	}
}

// loadIdentity asks for the passphrase and decrypts the identity.
func (e *Env) loadIdentity() (*age.HybridIdentity, error) {
	paths, err := e.identityPaths()
	if err != nil {
		return nil, err
	}
	pass, err := e.Prompter.ReadSecret("Passphrase for " + paths.Identity + ": ")
	if err != nil {
		return nil, err
	}
	return identity.Load(paths, pass)
}
