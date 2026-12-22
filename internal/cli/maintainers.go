package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/fsutil"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/maintainers"
	"github.com/gesellix/placet/internal/signing"
	"github.com/gesellix/placet/internal/vault"
)

// initHere refuses the working directory for init when the repository's root
// is above it, or placet is set up above it: the other commands would then
// find another .placet depending on where they run.
func initHere(wd string) error {
	above := ""
	for d := wd; ; {
		if d != wd {
			if fi, err := os.Stat(filepath.Join(d, ConfigDir)); err == nil && fi.IsDir() {
				return fmt.Errorf("placet is set up in %s already (to set up another one here, pass --dir .)", d)
			}
		}
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			above = d
			break
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	if above != "" && above != wd {
		return fmt.Errorf("%s is a subdirectory of the checkout %s: pass --dir %s for its root, or --dir . to set up placet here", wd, above, above)
	}
	return nil
}

func newInitCommand(env *Env) *cobra.Command {
	var login string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up placet in this repository, with you as the first maintainer",
		Long: `Create ` + ConfigDir + `/maintainers in the repository directory (--dir, default:
the working directory), listing you with your public key from placet keygen.
Your GitHub login comes from the gh login unless --login is given.
In a subdirectory of a checkout, or below a directory that has
` + ConfigDir + ` already, init asks for an explicit --dir.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			if dir == "" {
				wd, err := env.getwd()
				if err != nil {
					return err
				}
				if err := initHere(wd); err != nil {
					return err
				}
				dir = wd
			}
			root, err := filepath.Abs(dir)
			if err != nil {
				return err
			}
			p := project{root: root}

			paths, err := env.identityPaths()
			if err != nil {
				return err
			}
			pub, err := identity.LoadPublic(paths)
			if err != nil {
				return err
			}
			if pub.Signing == nil {
				return errors.New("your identity has no signing key: run placet keygen --upgrade first")
			}
			if login == "" {
				gh, err := env.github()
				if err != nil {
					return fmt.Errorf("%w (or pass --login)", err)
				}
				if login, err = gh.CurrentLogin(); err != nil {
					return fmt.Errorf("find your GitHub login (or pass --login): %w", err)
				}
			}

			l := &maintainers.List{}
			if err := l.Add(maintainers.Maintainer{Login: login, Recipient: pub.Recipient, Signing: pub.Signing}); err != nil {
				return err
			}
			if err := os.MkdirAll(p.configDir(), 0o755); err != nil {
				return err
			}
			if err := fsutil.WriteFileExclusive(p.maintainersPath(), l.Marshal(), 0o644); err != nil {
				if errors.Is(err, os.ErrExist) {
					return fmt.Errorf("%s exists already: placet is set up here", p.maintainersPath())
				}
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created %s with maintainer %s.\n", p.maintainersPath(), login)
			fmt.Fprintf(cmd.OutOrStdout(), "Commit it, and consider a CODEOWNERS entry for %s/.\n", ConfigDir)
			fmt.Fprintf(cmd.OutOrStdout(), "\nNext, say which job receives which secrets in %s, for example:\n\n%s\nThen add the secrets (placet vault add) and run placet profiles check.\n", p.deliveryPath(), deliveryTemplate)
			return nil
		},
	}
	cmd.Flags().StringVar(&login, "login", "", "your GitHub login (default: from the gh login)")
	return cmd
}

func newMaintainersCommand(env *Env) *cobra.Command {
	cmd := group(&cobra.Command{
		Use:   "maintainers",
		Short: "List and change the maintainers who can decrypt the vault",
	})
	remove := withYes(&cobra.Command{
		Use:               "remove <login>",
		ValidArgsFunction: completeLogins(env),
		Short:             "Remove a maintainer and re-encrypt the vault without them",
		Long: `Remove a maintainer and re-encrypt the vault without them.

A removed maintainer may have kept copies of secrets they could decrypt
before, including from the git history. To revoke their access for real,
rotate those secrets (new keys, new tokens) and update the vault.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			l, err := p.maintainers()
			if err != nil {
				return err
			}
			if err := l.Remove(args[0]); err != nil {
				return err
			}
			if err := env.confirm(cmd, fmt.Sprintf("Remove maintainer %s and re-encrypt the vault without them?", args[0])); err != nil {
				return err
			}
			msg := fmt.Sprintf("Removed %s. They may still hold earlier copies of the secrets: rotate them to revoke access.", args[0])
			err = saveAndRekey(cmd, env, p, l, msg)
			if errors.Is(err, errNotMaintainer) {
				return fmt.Errorf("%w: to remove yourself, ask another maintainer to run the removal (the vault is re-signed by a remaining maintainer)", err)
			}
			return err
		},
	})
	add := newMaintainersAddCommand(env)
	// Both re-encrypt the vault, which binds its entries to the repository.
	for _, c := range []*cobra.Command{add, remove} {
		c.Flags().String("repo", "", "GitHub repository as owner/name, which re-encrypted entries are bound to (default: the origin remote of the checkout)")
	}
	cmd.AddCommand(newMaintainersListCommand(env), add, remove, newMaintainersCheckCommand(env))
	return cmd
}

func newMaintainersAddCommand(env *Env) *cobra.Command {
	var replace bool
	cmd := &cobra.Command{
		Use: "add <login> <age-key> [<signing-key>]",
		Example: `  placet maintainers add octocat age1pq1... placet-sig1:...
  placet maintainers add --replace octocat $(placet recipient)   # after placet keygen --upgrade`,
		Short: "Add a maintainer and re-encrypt the vault to include them",
		Long: `Add a maintainer with the public keys "placet recipient" prints, and
re-encrypt the vault to include them:

  placet maintainers add <login> <age1pq1...> <placet-sig1:...>

--replace changes the keys of an existing maintainer, for example after
"placet keygen --upgrade" added a signing key. The vault is re-encrypted
and re-signed only if the age key or an existing signing key changes. You
need an identity the vault is encrypted to, so another maintainer has to
replace keys you lost.`,
		Args: cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			l, err := p.maintainers()
			if err != nil {
				return err
			}
			m := maintainers.Maintainer{Login: args[0]}
			if m.Recipient, err = age.ParseHybridRecipient(strings.TrimSpace(args[1])); err != nil {
				return fmt.Errorf("not a post-quantum age public key (age1pq1...): %w", err)
			}
			if len(args) == 3 {
				if m.Signing, err = signing.ParsePublicKey(strings.TrimSpace(args[2])); err != nil {
					return err
				}
			}
			if replace {
				if old, ok := l.Find(m.Login); ok && old.Signing != nil && m.Signing == nil {
					return fmt.Errorf("%s has a signing key, which this would remove: pass the new signing key (placet-sig1:...) as well", old.Login)
				}
				err = l.Replace(m)
			} else {
				err = l.Add(m)
			}
			if err != nil {
				return err
			}
			verb := "Added"
			if replace {
				verb = "Updated"
			}
			msg := fmt.Sprintf("%s %s.", verb, args[0])
			if m.Signing == nil {
				msg += " They have no signing key yet, so they cannot write secrets."
			}
			return saveAndRekey(cmd, env, p, l, msg)
		},
	}
	cmd.Flags().BoolVar(&replace, "replace", false, "change the keys of an existing maintainer")
	return cmd
}

// saveAndRekey re-encrypts the vault to the changed list before saving the
// list, so that a failed re-encryption leaves both unchanged. Existing
// signatures are checked against the list as it was; the entries are signed
// again by the maintainer running the command. If neither the age keys nor
// the signing keys that may have signed entries change, the vault stays as
// it is.
func saveAndRekey(cmd *cobra.Command, env *Env, p project, l *maintainers.List, done string) error {
	old, err := p.maintainers()
	if err != nil {
		return err
	}
	names, err := p.vault().List()
	if err != nil {
		return err
	}
	rekey := len(names) > 0 && (!sameRecipients(old, l) || signingKeyChanged(old, l))
	if rekey {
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
		if _, err := v.Rekey(id.Age, l.Recipients(), vault.RekeyOptions{
			Verifier: old, Signer: signer, Vouch: env.vouch(cmd, signer.Login, v.Repo),
		}); err != nil {
			return err
		}
	}
	if err := l.Save(p.maintainersPath()); err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, done)
	if rekey {
		fmt.Fprintf(out, "Re-encrypted %d secret(s).\n", len(names))
	}
	fmt.Fprintln(out, "Commit the change through a reviewed pull request.")
	return nil
}

// signingKeyChanged reports whether someone in old has another signing key,
// or none, in l: what they signed would not verify any more.
func signingKeyChanged(old, l *maintainers.List) bool {
	for _, m := range old.Entries() {
		if m.Signing == nil {
			continue
		}
		if now, ok := l.SigningKey(m.Login); !ok || !now.Equal(m.Signing) {
			return true
		}
	}
	return false
}

func sameRecipients(a, b *maintainers.List) bool {
	keys := func(l *maintainers.List) string {
		var s []string
		for _, m := range l.Entries() {
			s = append(s, m.Recipient.String())
		}
		sort.Strings(s)
		return strings.Join(s, ",")
	}
	return keys(a) == keys(b)
}

var errNotMaintainer = errors.New("your key is not in the maintainers list")

// signerFor finds the maintainer running the command, by their age key,
// and checks that their identity and their entry carry the same signing
// key.
func signerFor(l *maintainers.List, id *identity.Identity) (signing.Signer, error) {
	m, ok := l.FindByRecipient(id.Age.Recipient())
	if !ok {
		return signing.Signer{}, errNotMaintainer
	}
	fix := fmt.Sprintf("placet maintainers add --replace %s $(placet recipient)", m.Login)
	if id.Signing == nil {
		return signing.Signer{}, fmt.Errorf("your identity has no signing key: run placet keygen --upgrade, then %s", fix)
	}
	if m.Signing == nil || !m.Signing.Equal(id.Signing.Public()) {
		return signing.Signer{}, fmt.Errorf("your entry in the maintainers list does not have your signing key: run %s", fix)
	}
	return signing.Signer{Login: m.Login, Key: id.Signing}, nil
}

// vouch asks the maintainer to vouch for unsigned secrets before they are
// signed in their name.
func (e *Env) vouch(cmd *cobra.Command, login, repo string) func([]vault.Unverified) (bool, error) {
	return func(unverified []vault.Unverified) (bool, error) {
		out := cmd.OutOrStdout()
		fmt.Fprintf(out, "These secrets are not signed for %s:\n", repo)
		for _, u := range unverified {
			switch {
			case u.Signer == "":
				fmt.Fprintf(out, "  %s: unsigned (written by an earlier placet, or by someone who is no maintainer)\n", u.Name)
			case u.Repo == "":
				fmt.Fprintf(out, "  %s: signed by %s, but not bound to a repository (written by an earlier placet, or copied from another repository)\n", u.Name, u.Signer)
			default:
				fmt.Fprintf(out, "  %s: signed by %s for %s (that was this repository before a rename or transfer, or the file was copied from there)\n", u.Name, u.Signer, u.Repo)
			}
		}
		fmt.Fprintln(out, "Check in the git history who added them, and that they were written for this")
		fmt.Fprintln(out, "repository, before going on:")
		for _, u := range unverified {
			fmt.Fprintf(out, "  git log --format='%%h %%an %%ad %%s' -- %s/vault/%s.age\n", ConfigDir, u.Name)
		}
		return e.Prompter.Confirm(fmt.Sprintf("Sign them as %s for %s?", login, repo))
	}
}

// shortKey shortens a long public key for display.
func shortKey(k string) string {
	if len(k) <= 32 {
		return k
	}
	return k[:24] + "..." + k[len(k)-8:]
}

func newMaintainersCheckCommand(env *Env) *cobra.Command {
	var repo string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check that every maintainer has the maintain or admin role on GitHub",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			l, err := p.maintainers()
			if err != nil {
				return err
			}
			r, err := p.repo(repo)
			if err != nil {
				return err
			}
			gh, err := env.github()
			if err != nil {
				return err
			}
			failed := 0
			for _, m := range l.Entries() {
				role, err := gh.Role(r, m.Login)
				switch {
				case err != nil:
					failed++
					fmt.Fprintf(cmd.OutOrStdout(), "%s: %v\n", m.Login, err)
				case maintainers.MayRelease(role):
					fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", m.Login, role)
				default:
					failed++
					fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (not maintain or admin)\n", m.Login, role)
				}
			}
			if failed > 0 {
				return fmt.Errorf("%d maintainer(s) without the maintain or admin role on %s", failed, r)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&repo, "repo", "", "GitHub repository as owner/name (default: the origin remote of the checkout)")
	return cmd
}

// listedMaintainer is one entry of maintainers list --json.
type listedMaintainer struct {
	Login     string `json:"login"`
	Recipient string `json:"recipient"`
	Signing   string `json:"signing,omitempty"`
}

func newMaintainersListCommand(env *Env) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "Show the maintainers and their keys",
		Example: `  placet maintainers list
  placet maintainers list --json`,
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
			out := cmd.OutOrStdout()
			if asJSON {
				list := []listedMaintainer{}
				for _, m := range l.Entries() {
					e := listedMaintainer{Login: m.Login, Recipient: m.Recipient.String()}
					if m.Signing != nil {
						e.Signing = m.Signing.String()
					}
					list = append(list, e)
				}
				return writeJSON(out, list)
			}
			for _, m := range l.Entries() {
				sig := "no signing key"
				if m.Signing != nil {
					sig = "signing key " + shortKey(m.Signing.String())
				}
				fmt.Fprintf(out, "%s  %s  %s\n", m.Login, shortKey(m.Recipient.String()), sig)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print a JSON array of {login, recipient, signing} with the full keys")
	return cmd
}

// completeLogins completes the logins in the maintainers list.
func completeLogins(env *Env) cobra.CompletionFunc {
	return func(cmd *cobra.Command, args []string, _ string) ([]cobra.Completion, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		p, err := findProject(cmd, env)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		l, err := p.maintainers()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		var logins []string
		for _, m := range l.Entries() {
			logins = append(logins, m.Login)
		}
		return logins, cobra.ShellCompDirectiveNoFileComp
	}
}
