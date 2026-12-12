package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/gesellix/release-it/internal/vault"
)

// maxSecretSize bounds what vault add reads, as a guard against piping in
// the wrong thing.
const maxSecretSize = 16 << 20

func newVaultCommand(env *Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vault",
		Short: "Manage the team vault of encrypted secrets",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List the secrets (names only, nothing is decrypted)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := findProject(cmd, env)
				if err != nil {
					return err
				}
				names, err := p.vault().List()
				if err != nil {
					return err
				}
				for _, n := range names {
					fmt.Fprintln(cmd.OutOrStdout(), n)
				}
				return nil
			},
		},
		newVaultAddCommand(env),
		&cobra.Command{
			Use:   "remove <name>",
			Short: "Remove a secret from the vault (it stays in the git history)",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				p, err := findProject(cmd, env)
				if err != nil {
					return err
				}
				if err := p.vault().Remove(args[0]); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Removed %s. Earlier versions stay in the git history.\n", args[0])
				return nil
			},
		},
		&cobra.Command{
			Use:   "verify",
			Short: "Check that you can decrypt every secret and who signed it (prints sizes, never values)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := findProject(cmd, env)
				if err != nil {
					return err
				}
				names, err := p.vault().List()
				if err != nil {
					return err
				}
				if len(names) == 0 {
					fmt.Fprintln(cmd.OutOrStdout(), "The vault is empty.")
					return nil
				}
				l, err := p.maintainers()
				if err != nil {
					return err
				}
				id, err := env.loadIdentity()
				if err != nil {
					return err
				}
				failed := 0
				for _, n := range names {
					e, err := p.vault().Get(n, id.Age, l)
					if err != nil {
						failed++
						fmt.Fprintf(cmd.OutOrStdout(), "%s: %v\n", n, err)
						continue
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s: ok (%d bytes, signed by %s)\n", n, len(e.Value), e.Signer)
				}
				if failed > 0 {
					return fmt.Errorf("%d secret(s) could not be decrypted or verified", failed)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "rekey",
			Short: "Re-encrypt and re-sign every secret for the current maintainers",
			Long: `Re-encrypt every secret to the current maintainers and sign it again as you.
Every existing signature is checked first. Secrets without a signature
(written by an earlier release-it) are listed, and rekey asks whether you
vouch for them before signing them.`,
			Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				p, err := findProject(cmd, env)
				if err != nil {
					return err
				}
				l, err := p.maintainers()
				if err != nil {
					return err
				}
				id, err := env.loadIdentity()
				if err != nil {
					return err
				}
				signer, err := signerFor(l, id)
				if err != nil {
					return err
				}
				names, err := p.vault().Rekey(id.Age, l.Recipients(), vault.RekeyOptions{
					Verifier: l, Signer: signer, Vouch: env.vouch(cmd, signer.Login),
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Re-encrypted %d secret(s) to %d maintainer(s).\n", len(names), len(l.Entries()))
				return nil
			},
		},
	)
	return cmd
}

func newVaultAddCommand(env *Env) *cobra.Command {
	var (
		file    string
		replace bool
	)
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Sign and encrypt a secret into the vault, from a file or stdin",
		Long: `Sign a secret as you, encrypt it to all maintainers, and store it in the vault.

The value comes from --file, or from stdin. On a terminal, stdin is read
without echo, up to the end of the line; a pipe is read completely, unchanged.
Signing needs your passphrase, which is asked for after the value.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			l, err := p.maintainers()
			if err != nil {
				return err
			}
			exists, err := p.vault().Has(name)
			if err != nil {
				return err
			}
			if exists && !replace {
				return fmt.Errorf("secret %q exists already (pass --replace to overwrite it)", name)
			}
			value, err := readSecretValue(env, file)
			if err != nil {
				return err
			}
			if len(value) == 0 {
				return errors.New("the secret is empty")
			}
			id, err := env.loadIdentity()
			if err != nil {
				return err
			}
			signer, err := signerFor(l, id)
			if err != nil {
				return err
			}
			if err := p.vault().Put(name, value, l.Recipients(), signer); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Stored %s (%d bytes) for %d maintainer(s).\n", name, len(value), len(l.Entries()))
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "read the secret from this file")
	cmd.Flags().BoolVar(&replace, "replace", false, "overwrite an existing secret")
	return cmd
}

func readSecretValue(env *Env, file string) ([]byte, error) {
	if file != "" {
		return readLimited(file)
	}
	if f, ok := env.Stdin.(*os.File); ok && isTerminal(f) {
		s, err := env.Prompter.ReadSecret("Secret value: ")
		return []byte(s), err
	}
	b, err := io.ReadAll(io.LimitReader(env.Stdin, maxSecretSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSecretSize {
		return nil, fmt.Errorf("the secret is larger than %d bytes", maxSecretSize)
	}
	return b, nil
}

func readLimited(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxSecretSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxSecretSize)
	}
	return os.ReadFile(path)
}
