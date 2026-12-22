package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/identity"
)

func newKeygenCommand(env *Env) *cobra.Command {
	var upgrade bool
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Create your post-quantum identity, protected by a passphrase",
		Long: `Create your identity: a post-quantum age key (ML-KEM-768 + X25519) to decrypt
the vault, and a signing key (Ed25519 + ML-DSA-65) to sign what you write
into it. Both are encrypted with a passphrase. keygen prints the public
keys; share them with the other maintainers, keep the passphrase to yourself.

The identity is stored in the user configuration directory, or at
$` + identity.EnvPath + ` if set. An existing identity is never overwritten.

--upgrade adds a signing key to an identity made by an earlier placet,
keeping its age key, and keeps the old files with the suffix ".v1".`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := env.identityPaths()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if upgrade {
				pass, err := env.Prompter.ReadSecret("Passphrase for " + paths.Identity + ": ")
				if err != nil {
					return err
				}
				defer clear(pass)
				id, err := identity.Upgrade(paths, string(pass))
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "Added a signing key to %s (old files kept as *.v1).\n", paths.Identity)
				printPublic(out, paths, id.Public())
				fmt.Fprintln(out, "Update your entry: placet maintainers add --replace <login> $(placet recipient)")
				return nil
			}
			// Before asking anything: an existing identity is never
			// overwritten.
			if err := paths.CheckFree(); err != nil {
				return err
			}
			pass, err := env.Prompter.ReadSecret(fmt.Sprintf("New passphrase (at least %d characters): ", identity.MinPassphraseLen))
			if err != nil {
				return err
			}
			defer clear(pass)
			if len(pass) < identity.MinPassphraseLen {
				return fmt.Errorf("the passphrase must have at least %d characters", identity.MinPassphraseLen)
			}
			again, err := env.Prompter.ReadSecret("Repeat the passphrase: ")
			if err != nil {
				return err
			}
			defer clear(again)
			if !bytes.Equal(pass, again) {
				return errors.New("the passphrases differ")
			}
			id, err := identity.Generate(paths, string(pass))
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Identity: %s\n", paths.Identity)
			printPublic(out, paths, id.Public())
			fmt.Fprintln(out, "Losing the passphrase or the identity file means another maintainer must re-add you.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&upgrade, "upgrade", false, "add a signing key to an existing identity")
	return cmd
}

func printPublic(out io.Writer, paths identity.Paths, pub *identity.Public) {
	fmt.Fprintf(out, "Public keys (also in %s):\n%s", paths.Recipient, pub.Marshal())
}

func newRecipientCommand(env *Env) *cobra.Command {
	return &cobra.Command{
		Use:   "recipient",
		Short: "Print your public keys (age key and signing key)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := env.identityPaths()
			if err != nil {
				return err
			}
			pub, err := identity.LoadPublic(paths)
			if err != nil {
				return err
			}
			fmt.Fprint(cmd.OutOrStdout(), string(pub.Marshal()))
			if pub.Signing == nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "No signing key yet: run placet keygen --upgrade.")
			}
			return nil
		},
	}
}

// checkIdentity reports a missing identity file, for commands that ask for
// something else before the passphrase.
func (e *Env) checkIdentity() error {
	paths, err := e.identityPaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(paths.Identity); err != nil {
		return fmt.Errorf("open the identity (create one with placet keygen): %w", err)
	}
	return nil
}

// passphraseAttempts is how often loadIdentity asks for the passphrase.
const passphraseAttempts = 3

// loadIdentity asks for the passphrase and decrypts the identity; a wrong
// passphrase is asked for again, up to passphraseAttempts times.
func (e *Env) loadIdentity() (*identity.Identity, error) {
	paths, err := e.identityPaths()
	if err != nil {
		return nil, err
	}
	prompt := "Passphrase for " + paths.Identity + ": "
	for attempt := 1; ; attempt++ {
		id, err := e.tryIdentity(paths, prompt)
		if !errors.Is(err, identity.ErrWrongPassphrase) || attempt == passphraseAttempts {
			return id, err
		}
		prompt = "Wrong passphrase, try again: "
	}
}

// decryptIdentity is loadIdentity for a caller that keeps the identity:
// it returns the decrypted file, for locked memory (deliver).
func (e *Env) decryptIdentity() ([]byte, error) {
	paths, err := e.identityPaths()
	if err != nil {
		return nil, err
	}
	prompt := "Passphrase for " + paths.Identity + ": "
	for attempt := 1; ; attempt++ {
		pass, err := e.Prompter.ReadSecret(prompt)
		if err != nil {
			return nil, err
		}
		plain, err := identity.Decrypt(paths, string(pass))
		clear(pass)
		if !errors.Is(err, identity.ErrWrongPassphrase) || attempt == passphraseAttempts {
			return plain, err
		}
		prompt = "Wrong passphrase, try again: "
	}
}

func (e *Env) tryIdentity(paths identity.Paths, prompt string) (*identity.Identity, error) {
	pass, err := e.Prompter.ReadSecret(prompt)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	// The identity API takes a string, so one copy of the passphrase
	// remains that cannot be wiped.
	return identity.Load(paths, string(pass))
}
