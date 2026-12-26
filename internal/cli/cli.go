// Package cli implements the placet command line.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/maintainers"
	"github.com/gesellix/placet/internal/settings"
	"github.com/gesellix/placet/internal/vault"
)

// ConfigDir is the directory placet keeps in a repository.
const ConfigDir = ".placet"

// Prompter asks the user for secret input without echoing it, and for
// yes/no confirmations. ReadSecret returns bytes, not a string, so that the
// caller can wipe them (clear) after use.
type Prompter interface {
	ReadSecret(prompt string) ([]byte, error)
	Confirm(question string) (bool, error)
}

// GitHub is the part of the GitHub API the commands use.
type GitHub interface {
	CurrentLogin() (string, error)
	Role(repo github.Repo, login string) (string, error)
	// FileAt reads a file on the default branch; github.ErrNotFound if
	// it does not exist.
	FileAt(repo github.Repo, path string) ([]byte, error)
	EnvironmentExists(repo github.Repo, name string) (bool, error)
	// The settings commands read more, on top of FileAt.
	settings.GitHub
	settings.Writer
}

// Env carries everything the commands touch outside of their arguments, so
// tests can replace it.
type Env struct {
	// Version is the placet version, shown by --version.
	Version  string
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Prompter Prompter
	// GitHub is created lazily; nil means "use the gh login".
	GitHub func() (GitHub, error)
	// Identity returns the identity paths; nil means identity.DefaultPaths.
	Identity func() (identity.Paths, error)
	// Getwd returns the working directory; nil means os.Getwd.
	Getwd func() (string, error)
	// Getenv reads environment variables; nil means os.Getenv.
	Getenv func(string) string
	// APIClient creates the client for deliver and the runner side: with
	// the gh login when token is empty, else with the token. nil means
	// github.NewClient and github.NewClientWithToken.
	APIClient func(token string) (*github.Client, error)
	// Deliver runs a delivery; nil means deliver.Deliver.
	Deliver func(context.Context, deliver.Deps, deliver.Options) error
}

func (e *Env) getenv(key string) string {
	if e.Getenv != nil {
		return e.Getenv(key)
	}
	return os.Getenv(key)
}

func (e *Env) apiClient(token string) (*github.Client, error) {
	if e.APIClient != nil {
		return e.APIClient(token)
	}
	if token == "" {
		return github.NewClient()
	}
	return github.NewClientWithToken(token)
}

func (e *Env) deliver(ctx context.Context, deps deliver.Deps, opts deliver.Options) error {
	if e.Deliver != nil {
		return e.Deliver(ctx, deps, opts)
	}
	return deliver.Deliver(ctx, deps, opts)
}

func (e *Env) identityPaths() (identity.Paths, error) {
	if e.Identity != nil {
		return e.Identity()
	}
	return identity.DefaultPaths()
}

func (e *Env) getwd() (string, error) {
	if e.Getwd != nil {
		return e.Getwd()
	}
	return os.Getwd()
}

// NewRootCommand builds the command tree.
func NewRootCommand(env *Env) *cobra.Command {
	root := &cobra.Command{
		Use:           "placet",
		Short:         "Deliver release secrets into approved CI runs, without storing them in GitHub",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       env.Version,
		Long: `placet delivers release secrets (signing keys, registry and store
credentials) into approved GitHub Actions runs, without storing them in
GitHub. The secrets live encrypted in the repository (.placet/vault/) or on
a maintainer's machine; a maintainer runs placet deliver while the release
job waits.

Getting started: placet keygen, then placet init in the repository.
The guide: https://github.com/gesellix/placet/blob/main/docs/guide.md`,
	}
	if root.Version == "" {
		root.Version = "dev"
	}
	root.SetIn(env.Stdin)
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)

	root.AddGroup(
		&cobra.Group{ID: "setup", Title: "Setting up (each maintainer, once):"},
		&cobra.Group{ID: "repo", Title: "The repository's maintainers and secrets:"},
		&cobra.Group{ID: "release", Title: "Releasing:"},
		&cobra.Group{ID: "runner", Title: "Runner side (used by the receive and cleanup actions):"},
	)
	add := func(group string, cmds ...*cobra.Command) {
		for _, c := range cmds {
			c.GroupID = group
			root.AddCommand(c)
		}
	}
	initCmd, maintainersCmd, vaultCmd, profilesCmd, settingsCmd, deliverCmd := newInitCommand(env), newMaintainersCommand(env), newVaultCommand(env), newProfilesCommand(env), newSettingsCommand(env), newDeliverCommand(env)
	// --dir only where a repository is used: not for the identity or the
	// runner commands.
	for _, c := range []*cobra.Command{initCmd, maintainersCmd, vaultCmd, profilesCmd, settingsCmd, deliverCmd} {
		c.PersistentFlags().String("dir", "", "repository directory (default: the nearest directory with "+ConfigDir+")")
	}
	add("setup", newKeygenCommand(env), newRecipientCommand(env), initCmd)
	add("repo", maintainersCmd, vaultCmd, profilesCmd, settingsCmd)
	add("release", deliverCmd)
	add("runner", newReceiveCommand(env), newCleanupCommand(env))
	root.AddGroup(&cobra.Group{ID: "other", Title: "Other:"})
	root.SetHelpCommandGroupID("other")
	root.SetCompletionCommandGroupID("other")
	// pflag v1.1.0 shows every bool flag as "--yes[=true|false]"; the
	// flags work as switches, so show them as such (spaces keep the
	// columns aligned).
	cobra.AddTemplateFunc("plainBools", func(s string) string {
		return strings.ReplaceAll(s, "[=true|false]", strings.Repeat(" ", len("[=true|false]")))
	})
	root.SetUsageTemplate(strings.ReplaceAll(root.UsageTemplate(), "FlagUsages | trimTrailingWhitespaces", "FlagUsages | plainBools | trimTrailingWhitespaces"))
	return root
}

// project is a repository that placet is set up in.
type project struct {
	root string
}

func (p project) configDir() string       { return filepath.Join(p.root, ConfigDir) }
func (p project) maintainersPath() string { return filepath.Join(p.configDir(), "maintainers") }
func (p project) vaultDir() string        { return filepath.Join(p.configDir(), "vault") }

// vault is the repository vault for listing, checking for and removing
// entries; reading and writing them needs boundVault.
func (p project) vault() *vault.Vault { return vault.New(p.vaultDir(), "") }

// boundVault is the repository vault bound to its GitHub repository (--repo,
// or the origin remote), which entries are signed for and checked against.
func (p project) boundVault(cmd *cobra.Command) (*vault.Vault, error) {
	override, _ := cmd.Flags().GetString("repo")
	r, err := p.repo(override)
	if err != nil {
		return nil, err
	}
	return vault.New(p.vaultDir(), r.String()), nil
}

func (p project) maintainers() (*maintainers.List, error) {
	l, err := maintainers.Load(p.maintainersPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no %s (run placet init)", p.maintainersPath())
	}
	return l, err
}

// repo returns the GitHub repository: the override if given, else the
// one the project's checkout has as its "origin" remote.
func (p project) repo(override string) (github.Repo, error) {
	if override != "" {
		return github.ParseRepo(override)
	}
	r, err := github.RepoFromCheckout(p.root)
	if err != nil {
		return github.Repo{}, fmt.Errorf("find the GitHub repository (or pass --repo owner/name): %w", err)
	}
	return r, nil
}

// localVaults loads the maintainer's local vaults for the project's
// repository (--repo, or the origin remote). Without a file there are none;
// a file that cannot be read or parsed is an error. When the repository
// cannot be determined (no --repo, no origin remote, no PLACET_VAULTS), local
// vaults are skipped, which keeps repositories without a remote working; if
// this user has local vaults at all, a hint on stderr says how they are
// found.
func (p project) localVaults(cmd *cobra.Command) (*localvault.Set, error) {
	path, err := p.localVaultsPath(cmd)
	if errors.As(err, new(noRepositoryError)) {
		if localvault.HasUserVaults() {
			fmt.Fprintf(cmd.ErrOrStderr(), "Local vaults were not looked up: %v\n"+
				"They are found by the repository's owner and name, so pass --repo owner/name, add an origin remote, or set %s to the file.\n",
				err, localvault.EnvPath)
		}
		return &localvault.Set{}, nil
	}
	if err != nil {
		return nil, err
	}
	set, err := localvault.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return &localvault.Set{}, nil
	}
	return set, err
}

// noRepositoryError marks that the repository, and with it the local
// vaults file, could not be determined.
type noRepositoryError struct{ error }

func (e noRepositoryError) Unwrap() error { return e.error }

// localVaultsPath returns where the maintainer's local vaults file for the
// project's repository is, or would be.
func (p project) localVaultsPath(cmd *cobra.Command) (string, error) {
	override, _ := cmd.Flags().GetString("repo")
	repo, err := p.repo(override)
	if err != nil && os.Getenv(localvault.EnvPath) == "" {
		return "", noRepositoryError{err}
	}
	return localvault.PathFor(repo.Owner, repo.Name)
}

// localRunner runs local vault commands with the terminal for passphrases
// and standard error.
func (e *Env) localRunner(cmd *cobra.Command) *localvault.Runner {
	return &localvault.Runner{
		Prompt: e.Prompter.ReadSecret,
		Stdin:  e.Stdin,
		Stderr: cmd.ErrOrStderr(),
	}
}

// findProject uses --dir, or walks up from the working directory to the
// first directory that holds .placet.
func findProject(cmd *cobra.Command, env *Env) (project, error) {
	if dir, _ := cmd.Flags().GetString("dir"); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return project{}, err
		}
		if fi, err := os.Stat(filepath.Join(abs, ConfigDir)); err != nil || !fi.IsDir() {
			return project{}, fmt.Errorf("no %s directory in %s (run placet init there first, or correct --dir)", ConfigDir, abs)
		}
		return project{root: abs}, nil
	}
	wd, err := env.getwd()
	if err != nil {
		return project{}, err
	}
	for d := wd; ; {
		if fi, err := os.Stat(filepath.Join(d, ConfigDir)); err == nil && fi.IsDir() {
			return project{root: d}, nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			return project{}, fmt.Errorf("no %s directory in %s or above (run placet init, or pass --dir)", ConfigDir, wd)
		}
		d = parent
	}
}

func (e *Env) github() (GitHub, error) {
	if e.GitHub != nil {
		return e.GitHub()
	}
	return newGHClient()
}
