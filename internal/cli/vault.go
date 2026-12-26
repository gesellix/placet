package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/secret"
	"github.com/gesellix/placet/internal/vault"
)

// maxSecretSize bounds what vault add reads, as a guard against piping in
// the wrong thing.
const maxSecretSize = secret.MaxValueSize

func newVaultCommand(env *Env) *cobra.Command {
	cmd := group(&cobra.Command{
		Use:   "vault",
		Short: "Manage the repository vault of encrypted secrets (and show local vaults)",
	})
	list, add, verify := newVaultListCommand(env), newVaultAddCommand(env), newVaultVerifyCommand(env)
	rekey := newVaultRekeyCommand(env)
	// --repo where entries are signed for or checked against the
	// repository, or local vaults are looked up.
	for _, c := range []*cobra.Command{list, add, verify, rekey} {
		c.Flags().String("repo", "", "GitHub repository as owner/name, which entries are bound to and local vaults are found by (default: the origin remote of the checkout)")
	}
	cmd.AddCommand(
		list,
		add,
		withYes(&cobra.Command{
			Use:               "remove <name>",
			Short:             "Remove a secret from the vault (it stays in the git history)",
			Args:              cobra.ExactArgs(1),
			ValidArgsFunction: completeSecretNames(env),
			RunE: func(cmd *cobra.Command, args []string) error {
				p, err := findProject(cmd, env)
				if err != nil {
					return err
				}
				if has, err := p.vault().Has(args[0]); err != nil || !has {
					if err == nil {
						err = fmt.Errorf("no secret %q in the repository vault", args[0])
					}
					return err
				}
				if err := env.confirm(cmd, fmt.Sprintf("Remove secret %s from the repository vault?", args[0])); err != nil {
					return err
				}
				if err := p.vault().Remove(args[0]); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Removed %s. Earlier versions stay in the git history.\n", args[0])
				return nil
			},
		}),
		verify,
		rekey,
	)
	return cmd
}

func newVaultRekeyCommand(env *Env) *cobra.Command {
	return &cobra.Command{
		Use:   "rekey",
		Short: "Re-encrypt and re-sign every secret for the current maintainers",
		Long: `Re-encrypt every secret to the current maintainers and sign it again as you,
bound to this repository (--repo, or the origin remote).
Every existing signature is checked first. Secrets that are not signed for
this repository are listed, and rekey asks whether you vouch for them
before signing them: unsigned ones and ones without a repository (written
by an earlier placet), and ones bound to another repository (after a
rename or transfer, or copied from there).

After a rename or transfer, update the origin remote first (git remote
set-url), or pass --repo: placet reads the repository's name from there.`,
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
			v, err := p.boundVault(cmd)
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
			names, err := v.Rekey(id.Age, l.Recipients(), vault.RekeyOptions{
				Verifier: l, Signer: signer, Vouch: env.vouch(cmd, signer.Login, v.Repo),
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Re-encrypted %d secret(s) to %d maintainer(s) for %s.\n", len(names), len(l.Entries()), v.Repo)
			return nil
		},
	}
}

func newVaultAddCommand(env *Env) *cobra.Command {
	var (
		file    string
		from    string
		to      string
		prompt  string
		create  bool
		noCheck bool
		replace bool
	)
	cmd := &cobra.Command{
		Use: "add <name> [--to <local vault> -- <command>...]",
		Example: `  placet vault add android-keystore --file release.jks
  printf %s "$TOKEN" | placet vault add store-token
  placet vault add store-token                 # typed on the terminal, asked twice
  placet vault add store-token --from pass     # copy from the local vault "pass"
  placet vault add store-token --to pass -- pass show store-token   # add to the local vault "pass"`,
		Short: "Sign and encrypt a secret into the vault, or add a command to a local vault",
		Long: `Sign a secret as you, encrypt it to all maintainers, and store it in the vault.

The value comes from --file, or from stdin. On a terminal, stdin is read
without echo, up to the end of the line, and asked for a second time to
catch typos; a pipe is read completely, unchanged.
Signing needs your passphrase, which is asked for after the value.

With --from <local vault>, the value is the output of the command that the
local vault defines for <name>: this moves a secret into the repository
vault. Remove the local entry afterwards, since deliver refuses a name that
exists in both.

With --to <local vault>, nothing is stored in the repository: the command
after -- is written to your local vaults file, and deliver runs it to get the
value. placet runs it once before, and adds nothing if it fails or prints
nothing; only the size of the value is shown. --no-verify skips that.
--create creates the vault, and the file, if needed. If the command reads a
passphrase from its standard input, give a new vault a --passphrase-prompt:
the text placet shows when it asks for it, not the passphrase itself.`,
		Args: addArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if err := checkAddFlags(cmd); err != nil {
				return err
			}
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			if to != "" {
				return addToLocalVault(cmd, env, p, localvault.Addition{
					Vault: to, Name: name, Args: args[1:], Passphrase: prompt, Create: create, Replace: replace,
				}, noCheck)
			}
			l, err := p.maintainers()
			if err != nil {
				return err
			}
			v, err := p.boundVault(cmd)
			if err != nil {
				return err
			}
			exists, err := v.Has(name)
			if err != nil {
				return err
			}
			if exists && !replace {
				return fmt.Errorf("secret %q exists already (pass --replace to overwrite it)", name)
			}
			// Before the value is typed or read, not after.
			if err := env.checkIdentity(); err != nil {
				return err
			}
			var value []byte
			if from != "" {
				value, err = readFromLocalVault(cmd, env, p, from, name)
			} else {
				value, err = readSecretValue(env, file)
			}
			if err != nil {
				return err
			}
			defer clear(value)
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
			if err := v.Put(name, value, l.Recipients(), signer); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Stored %s (%d bytes) for %d maintainer(s), bound to %s.\n", name, len(value), len(l.Entries()), v.Repo)
			if from != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Remove %s from [vault %s] in your local vaults file: deliver refuses a name that is in more than one vault.\n", name, from)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "read the secret from this file")
	cmd.Flags().StringVar(&from, "from", "", "take the value from this local vault (see the guide)")
	cmd.Flags().StringVar(&to, "to", "", "add the command after -- to this local vault, instead of a value to the repository vault")
	cmd.Flags().StringVar(&prompt, "passphrase-prompt", "", "with --to, for a new vault: the text to ask for its passphrase with (not the passphrase)")
	cmd.Flags().BoolVar(&create, "create", false, "with --to: create the local vault if it does not exist")
	cmd.Flags().BoolVar(&noCheck, "no-verify", false, "with --to: add the entry without running its command")
	cmd.Flags().BoolVar(&replace, "replace", false, "overwrite an existing secret")
	return cmd
}

// addArgs checks the arguments of vault add: the name, and with --to a
// command after "--".
func addArgs(cmd *cobra.Command, args []string) error {
	dash := cmd.ArgsLenAtDash()
	if cmd.Flags().Changed("to") {
		if dash != 1 || len(args) < 2 {
			return usagef("--to needs the name, then -- and the command that prints the secret")
		}
		return nil
	}
	if dash == 1 && len(args) > 1 {
		return usagef("a command after -- needs --to <local vault>")
	}
	return cobra.ExactArgs(1)(cmd, args)
}

// checkAddFlags refuses flags of vault add that are empty or exclude each
// other.
func checkAddFlags(cmd *cobra.Command) error {
	if err := checkFlags(cmd, "file", "from", "to", "passphrase-prompt", "repo"); err != nil {
		return err
	}
	set := cmd.Flags().Changed
	switch {
	case set("from") && set("file"):
		return usagef("--from and --file exclude each other")
	case set("to") && (set("from") || set("file")):
		return usagef("--to excludes --from and --file")
	}
	for _, name := range []string{"passphrase-prompt", "create", "no-verify"} {
		if set(name) && !set("to") {
			return usagef("--%s needs --to", name)
		}
	}
	return nil
}

// addToLocalVault writes an entry to the maintainer's local vaults file,
// after its command printed a value (unless noVerify).
func addToLocalVault(cmd *cobra.Command, env *Env, p project, a localvault.Addition, noVerify bool) error {
	has, err := p.vault().Has(a.Name)
	if err != nil {
		return err
	}
	if has {
		return fmt.Errorf("secret %q is in the repository vault, and deliver refuses a name that is in more than one vault (placet vault remove %s first)", a.Name, a.Name)
	}
	path, err := p.localVaultsPath(cmd)
	if err != nil {
		return err
	}
	change, err := localvault.Prepare(path, a)
	if err != nil {
		return err
	}
	// Before the passphrase is typed, not after.
	missing := missingProgram(a.Args[0])
	if missing != nil && !noVerify {
		return missing
	}
	checked := "not checked, placet vault verify runs its command"
	if !noVerify {
		size, err := tryLocalEntry(cmd, env, change.Entry)
		if err != nil {
			return fmt.Errorf("nothing was added: %w (--no-verify adds an entry without running its command)", err)
		}
		checked = fmt.Sprintf("its command printed %d bytes", size)
	}
	if err := change.Write(); err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if change.NewVault {
		fmt.Fprintf(out, "Created local vault %s.\n", a.Vault)
	}
	verb := "Added"
	if change.Replaced {
		verb = "Replaced"
	}
	fmt.Fprintf(out, "%s %s in local vault %s (%s).\nFile: %s\n", verb, a.Name, a.Vault, checked, path)
	if missing != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Note: %v\n", missing)
	}
	return nil
}

// missingProgram explains a program that cannot be started.
func missingProgram(exe string) error {
	if strings.HasPrefix(exe, "~") {
		return nil // expanded only when the command runs
	}
	if _, err := exec.LookPath(exe); err != nil {
		return fmt.Errorf("%q was not found as a program; local vault commands run without a shell, so aliases do not work: use the full path", exe)
	}
	return nil
}

// tryLocalEntry runs the command of an entry and returns the size of the
// value.
func tryLocalEntry(cmd *cobra.Command, env *Env, e localvault.Entry) (int, error) {
	runner := env.localRunner(cmd)
	defer runner.Close()
	value, err := runner.Get(cmd.Context(), e.Vault, e.Secret)
	if err != nil {
		return 0, err
	}
	defer clear(value)
	if len(value) == 0 {
		return 0, errors.New("the command printed nothing")
	}
	return len(value), nil
}

// readFromLocalVault runs the command that the local vault defines for the
// secret.
func readFromLocalVault(cmd *cobra.Command, env *Env, p project, vaultName, name string) ([]byte, error) {
	local, err := p.localVaults(cmd)
	if err != nil {
		return nil, err
	}
	for _, v := range local.Vaults() {
		if v.Name != vaultName {
			continue
		}
		sec := v.Secret(name)
		if sec == nil {
			return nil, fmt.Errorf("local vault %s has no secret %q", vaultName, name)
		}
		runner := env.localRunner(cmd)
		defer runner.Close()
		return runner.Get(cmd.Context(), v, sec)
	}
	return nil, fmt.Errorf("no local vault %q (see placet vault list, or the local vaults file)", vaultName)
}

func readSecretValue(env *Env, file string) ([]byte, error) {
	if file != "" {
		return readLimited(file)
	}
	if f, ok := env.Stdin.(*os.File); ok && isTerminal(f) {
		return readTypedSecret(env.Prompter)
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

// sortedNames merges the names of the repository vault and the local
// vaults.
func sortedNames(repoNames []string, local *localvault.Set) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range append(append([]string(nil), repoNames...), local.Names()...) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// sourcesOf describes every vault that holds a secret.
func sourcesOf(name string, repoNames []string, local *localvault.Set) []string {
	var out []string
	for _, n := range repoNames {
		if n == name {
			out = append(out, "repository vault")
		}
	}
	for _, e := range local.Find(name) {
		out = append(out, "local vault "+e.Vault.Name)
	}
	return out
}

// listedSecret is one line of vault list --json.
type listedSecret struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"` // "repository", or "local:<vault>"
}

func newVaultListCommand(env *Env) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the secrets and where they come from (names only, nothing is decrypted or run)",
		Example: `  placet vault list
  placet vault list --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			names, err := p.vault().List()
			if err != nil {
				return err
			}
			local, err := p.localVaults(cmd)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if asJSON {
				list := []listedSecret{}
				for _, n := range sortedNames(names, local) {
					e := listedSecret{Name: n}
					if slices.Contains(names, n) {
						e.Sources = append(e.Sources, "repository")
					}
					for _, f := range local.Find(n) {
						e.Sources = append(e.Sources, "local:"+f.Vault.Name)
					}
					list = append(list, e)
				}
				return writeJSON(out, list)
			}
			if len(local.Vaults()) == 0 {
				for _, n := range names {
					fmt.Fprintln(out, n)
				}
				return nil
			}
			for _, n := range sortedNames(names, local) {
				sources := sourcesOf(n, names, local)
				note := ""
				if len(sources) > 1 {
					note = "  CONFLICT: deliver refuses a secret that is in more than one vault"
				}
				for _, src := range sources {
					fmt.Fprintf(out, "%s  (%s)%s\n", n, src, note)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of {name, sources}, a stable format for scripts")
	return cmd
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// completeSecretNames completes the names in the repository vault.
func completeSecretNames(env *Env) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		p, err := findProject(cmd, env)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		names, _ := p.vault().List()
		return names, cobra.ShellCompDirectiveNoFileComp
	}
}

// verifyRepository decrypts the repository vault's entries that are not
// in a local vault as well, and returns how many failed.
func verifyRepository(cmd *cobra.Command, env *Env, p project, names []string, local *localvault.Set, out io.Writer) (int, error) {
	var repoOnly []string
	for _, n := range names {
		if len(local.Find(n)) == 0 {
			repoOnly = append(repoOnly, n)
		}
	}
	if len(repoOnly) == 0 {
		return 0, nil
	}
	l, err := p.maintainers()
	if err != nil {
		return 0, err
	}
	v, err := p.boundVault(cmd)
	if err != nil {
		return 0, err
	}
	id, err := env.loadIdentity()
	if err != nil {
		return 0, err
	}
	failed := 0
	for _, n := range repoOnly {
		e, err := v.Get(n, id.Age, l)
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s: %v\n", n, err)
			continue
		}
		fmt.Fprintf(out, "%s: ok (%d bytes, signed by %s)\n", n, len(e.Value), e.Signer)
		clear(e.Value)
	}
	return failed, nil
}

// verifyLocal runs the command of every local vault entry and returns how
// many failed; a name in several vaults counts as failed.
func verifyLocal(cmd *cobra.Command, env *Env, names []string, local *localvault.Set, out io.Writer) int {
	runner := env.localRunner(cmd)
	defer runner.Close()
	failed := 0
	for _, n := range local.Names() {
		if sources := sourcesOf(n, names, local); len(sources) > 1 {
			failed++
			fmt.Fprintf(out, "%s: conflict, it is in %s (deliver refuses it)\n", n, strings.Join(sources, ", "))
			continue
		}
		e := local.Find(n)[0]
		value, err := runner.Get(cmd.Context(), e.Vault, e.Secret)
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s: %v\n", n, err)
			continue
		}
		fmt.Fprintf(out, "%s: ok (%d bytes, local vault %s)\n", n, len(value), e.Vault.Name)
		clear(value)
	}
	return failed
}

func newVaultVerifyCommand(env *Env) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check that every secret can be read (prints sizes and sources, never values)",
		Long: `Check that you can decrypt every secret of the repository vault and who signed
it, and run the command of every local vault entry (see the guide, "Local
vaults").
Prints sizes and where each secret comes from, never values. A local vault
that has a passphrase asks for it once.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			names, err := p.vault().List()
			if err != nil {
				return err
			}
			local, err := p.localVaults(cmd)
			if err != nil {
				return err
			}
			all := sortedNames(names, local)
			if len(all) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "The vault is empty.")
				return nil
			}
			out := cmd.OutOrStdout()
			failed, err := verifyRepository(cmd, env, p, names, local, out)
			if err != nil {
				return err
			}
			failed += verifyLocal(cmd, env, names, local, out)
			if failed > 0 {
				return fmt.Errorf("%d secret(s) could not be read, decrypted or verified", failed)
			}
			return nil
		},
	}
}

// readTypedSecret reads a secret typed on the terminal twice, since a typo
// would otherwise be stored, signed, and found only at release time.
func readTypedSecret(p Prompter) ([]byte, error) {
	value, err := p.ReadSecret("Secret value: ")
	if err != nil {
		return nil, err
	}
	again, err := p.ReadSecret("Repeat the secret value: ")
	if err != nil {
		clear(value)
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(value, again) {
		clear(value)
		return nil, errors.New("the values differ, nothing was stored")
	}
	return value, nil
}
