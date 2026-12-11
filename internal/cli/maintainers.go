package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/gesellix/release-it/internal/fsutil"
	"github.com/gesellix/release-it/internal/github"
	"github.com/gesellix/release-it/internal/identity"
	"github.com/gesellix/release-it/internal/maintainers"
)

func newInitCommand(env *Env) *cobra.Command {
	var login string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up release-it in this repository, with you as the first maintainer",
		Long: `Create ` + ConfigDir + `/maintainers in the repository directory (--dir, default:
the working directory), listing you with your public key from release-it keygen.
Your GitHub login comes from the gh login unless --login is given.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, _ := cmd.Flags().GetString("dir")
			if dir == "" {
				wd, err := env.getwd()
				if err != nil {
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
			rcpt, err := identity.LoadRecipient(paths)
			if err != nil {
				return err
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
			if err := l.Add(login, rcpt); err != nil {
				return err
			}
			if err := os.MkdirAll(p.configDir(), 0o755); err != nil {
				return err
			}
			if err := fsutil.WriteFileExclusive(p.maintainersPath(), l.Marshal(), 0o644); err != nil {
				if errors.Is(err, os.ErrExist) {
					return fmt.Errorf("%s exists already: release-it is set up here", p.maintainersPath())
				}
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created %s with maintainer %s.\n", p.maintainersPath(), login)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Commit it, and consider a CODEOWNERS entry for %s/.\n", ConfigDir)
			return nil
		},
	}
	cmd.Flags().StringVar(&login, "login", "", "your GitHub login (default: from the gh login)")
	return cmd
}

func newMaintainersCommand(env *Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "maintainers",
		Short: "List and change the maintainers who can decrypt the vault",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "list",
			Short: "List the maintainers",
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
				for _, m := range l.Entries() {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", m.Login, m.Recipient)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "add <login> <public-key>",
			Short: "Add a maintainer and re-encrypt the vault to include them",
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				p, err := findProject(cmd, env)
				if err != nil {
					return err
				}
				l, err := p.maintainers()
				if err != nil {
					return err
				}
				rcpt, err := age.ParseHybridRecipient(strings.TrimSpace(args[1]))
				if err != nil {
					return fmt.Errorf("not a post-quantum age public key (age1pq1...): %w", err)
				}
				if err := l.Add(args[0], rcpt); err != nil {
					return err
				}
				return saveAndRekey(cmd, env, p, l, fmt.Sprintf("Added %s.", args[0]))
			},
		},
		&cobra.Command{
			Use:   "remove <login>",
			Short: "Remove a maintainer and re-encrypt the vault without them",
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
				msg := fmt.Sprintf("Removed %s. They may still hold earlier copies of the secrets: rotate them to revoke access.", args[0])
				return saveAndRekey(cmd, env, p, l, msg)
			},
		},
		newMaintainersCheckCommand(env),
	)
	return cmd
}

// saveAndRekey re-encrypts the vault to the changed list before saving the
// list, so that a failed rekey leaves both unchanged (or, if it fails half
// way, the list unchanged and rekey can be run again).
func saveAndRekey(cmd *cobra.Command, env *Env, p project, l *maintainers.List, done string) error {
	names, err := p.vault().List()
	if err != nil {
		return err
	}
	if len(names) > 0 {
		id, err := env.loadIdentity()
		if err != nil {
			return err
		}
		if _, err := p.vault().Rekey(id, l.Recipients()); err != nil {
			return err
		}
	}
	if err := l.Save(p.maintainersPath()); err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintln(out, done)
	if len(names) > 0 {
		_, _ = fmt.Fprintf(out, "Re-encrypted %d secret(s).\n", len(names))
	}
	_, _ = fmt.Fprintln(out, "Commit the change through a reviewed pull request.")
	return nil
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
			if repo == "" {
				r, err := github.CurrentRepo()
				if err != nil {
					return fmt.Errorf("find the repository (or pass --repo owner/name): %w", err)
				}
				repo = r.String()
			}
			gh, err := env.github()
			if err != nil {
				return err
			}
			failed := 0
			for _, m := range l.Entries() {
				role, err := gh.Role(repo, m.Login)
				switch {
				case err != nil:
					failed++
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %v\n", m.Login, err)
				case github.MayRelease(role):
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", m.Login, role)
				default:
					failed++
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (not maintain or admin)\n", m.Login, role)
				}
			}
			if failed > 0 {
				return fmt.Errorf("%d maintainer(s) without the maintain or admin role on %s", failed, repo)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&repo, "repo", "", "repository as owner/name (default: from the git remotes)")
	return cmd
}
