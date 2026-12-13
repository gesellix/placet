package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/oidc"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/runner"
	"github.com/gesellix/placet/internal/vault"
)

func (p project) deliveryPath() string { return filepath.Join(p.configDir(), "delivery") }

func newDeliverCommand(env *Env) *cobra.Command {
	var (
		runID    int64
		yes      bool
		repo     string
		timeout  time.Duration
		interval time.Duration
	)
	cmd := &cobra.Command{
		Use: "deliver",
		Example: `  placet deliver                      # the one waiting run of a profiled workflow
  placet deliver --run 1234567890     # a run chosen by its ID (from its URL)
  placet deliver --repo owner/name    # when the checkout's origin is elsewhere`,
		Short: "Deliver secrets to a waiting workflow run",
		Long: `Deliver the secrets a workflow run asks for, after checking that the run's key
really belongs to it (OIDC token: repository, run, attempt, job, environment,
workflow, ref) and that .placet/delivery allows them for that job.

Without --run, deliver takes the one waiting or running run of a workflow
listed in .placet/delivery. It approves a pending deployment if the
Environment requires reviewers, asks before delivering, publishes the
payload (encrypted to the job's key and signed with your signing key) as a
ref, and removes that ref when done. The job
accepts the payload only if you are in .placet/maintainers at the commit
the run started from.

deliver writes to the repository with your gh login: it creates and deletes
refs/placet/<run>-<attempt>-<check run>, which holds only the encrypted
payload.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			set, err := profiles.Load(p.deliveryPath())
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("no %s: add a profile for the job that receives secrets (placet init prints an example; see the guide)", p.deliveryPath())
			}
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
			local, err := p.localVaults(cmd)
			if err != nil {
				return err
			}
			client, err := env.apiClient("")
			if err != nil {
				return err
			}

			// The identity is unlocked once, when first needed: for a secret
			// from the repository vault, or to sign the payload.
			var unlocked *identity.Identity
			unlock := func() (*identity.Identity, error) {
				if unlocked == nil {
					id, err := env.loadIdentity()
					if err != nil {
						return nil, err
					}
					unlocked = id
				}
				return unlocked, nil
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			httpClient := &http.Client{Timeout: 30 * time.Second}
			return env.deliver(ctx, deliver.Deps{
				GitHub:      boundGitHub{c: client, repo: r},
				Profiles:    set,
				Vault:       p.vault(),
				Local:       local,
				Commands:    env.localRunner(cmd),
				Maintainers: l,
				Identity: func() (age.Identity, error) {
					id, err := unlock()
					if err != nil {
						return nil, err
					}
					return id.Age, nil
				},
				Signer: func() (vault.Signer, error) {
					id, err := unlock()
					if err != nil {
						return vault.Signer{}, err
					}
					return signerFor(l, id)
				},
				KeySet: func(ctx context.Context) (oidc.KeySet, error) { return oidc.FetchKeySet(ctx, httpClient) },
				Confirm: func(q string) (bool, error) {
					ok, err := env.Prompter.Confirm(q)
					if errors.Is(err, ErrNoTerminal) {
						return false, fmt.Errorf("%w (pass --yes)", err)
					}
					return ok, err
				},
				Out: cmd.OutOrStdout(),
			}, deliver.Options{RunID: runID, Yes: yes, Timeout: timeout, Interval: interval})
		},
	}
	cmd.Flags().Int64Var(&runID, "run", 0, "the workflow run ID (default: the one waiting run)")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask before approving and delivering")
	cmd.Flags().StringVar(&repo, "repo", "", "GitHub repository as owner/name (default: the origin remote of the checkout)")
	cmd.Flags().DurationVar(&timeout, "timeout", 15*time.Minute, "how long to wait for the run's request, and again for each job's confirmation")
	cmd.Flags().DurationVar(&interval, "interval", 3*time.Second, "how often to look for the request and the confirmation")
	return cmd
}

// boundGitHub binds the client to one repository for deliver.
type boundGitHub struct {
	c    *github.Client
	repo github.Repo
}

func (b boundGitHub) RepoID() (string, error)                { return b.c.RepoID(b.repo) }
func (b boundGitHub) Job(id int64) (*github.Job, error)      { return b.c.Job(b.repo, id) }
func (b boundGitHub) Run(id int64) (*github.Run, error)      { return b.c.Run(b.repo, id) }
func (b boundGitHub) ActiveRuns() ([]github.Run, error)      { return b.c.ActiveRuns(b.repo) }
func (b boundGitHub) CreateBlob(data []byte) (string, error) { return b.c.CreateBlob(b.repo, data) }
func (b boundGitHub) CreateRef(ref, sha string) error        { return b.c.CreateRef(b.repo, ref, sha) }
func (b boundGitHub) DeleteRef(ref string) error             { return b.c.DeleteRef(b.repo, ref) }
func (b boundGitHub) RefBlob(ref string) ([]byte, bool, error) {
	return b.c.RefBlob(b.repo, ref)
}
func (b boundGitHub) FileAt(path, ref string) ([]byte, error) {
	return b.c.FileAt(b.repo, path, ref)
}
func (b boundGitHub) Artifacts(runID int64, name string) ([]github.Artifact, error) {
	return b.c.Artifacts(b.repo, runID, name)
}
func (b boundGitHub) ArtifactFile(id int64, file string) ([]byte, error) {
	return b.c.ArtifactFile(b.repo, id, file)
}
func (b boundGitHub) PendingDeployments(runID int64) ([]github.PendingDeployment, error) {
	return b.c.PendingDeployments(b.repo, runID)
}
func (b boundGitHub) ApproveDeployment(runID, envID int64, comment string) error {
	return b.c.ApproveDeployment(b.repo, runID, envID, comment)
}

// runnerEnv is the environment of a step in a GitHub Actions job.
func (e *Env) runnerEnv(cmd *cobra.Command) *runner.Env {
	return &runner.Env{
		Getenv: e.getenv,
		HTTP:   &http.Client{Timeout: 30 * time.Second},
		GitHub: func() (runner.GitHub, error) {
			r, err := github.ParseRepo(e.getenv("GITHUB_REPOSITORY"))
			if err != nil {
				return nil, fmt.Errorf("GITHUB_REPOSITORY: %w", err)
			}
			token := e.getenv("GITHUB_TOKEN")
			if token == "" {
				return nil, errors.New("no GitHub token (is GITHUB_TOKEN passed to the step?)")
			}
			c, err := e.apiClient(token)
			if err != nil {
				return nil, err
			}
			return boundGitHub{c: c, repo: r}, nil
		},
		Out: cmd.OutOrStdout(),
	}
}

// setOutputs appends step outputs to $GITHUB_OUTPUT, or prints them when
// not running in Actions.
func (e *Env) setOutputs(cmd *cobra.Command, kv ...string) error {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if strings.ContainsAny(kv[i+1], "\r\n") {
			return fmt.Errorf("output %s contains a line break", kv[i])
		}
		fmt.Fprintf(&b, "%s=%s\n", kv[i], kv[i+1])
	}
	path := e.getenv("GITHUB_OUTPUT")
	if path == "" {
		fmt.Fprint(cmd.OutOrStdout(), b.String())
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func newReceiveCommand(env *Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "receive",
		Short: "Runner side: receive secrets in a GitHub Actions job (used by the receive action)",
		Long: `The runner side of a delivery, normally run through the receive composite
action, which uploads the request and the acknowledgement as artifacts
between these steps:

  placet receive prepare <secret>...     key, OIDC token, request
  (actions/upload-artifact: the request)
  placet receive wait --work-dir <dir>   payload, secrets, acknowledgement
  (actions/upload-artifact: the acknowledgement)

The job needs "permissions: contents: read, id-token: write" and an
environment, and GITHUB_TOKEN in the step's environment.`,
	}

	prepare := &cobra.Command{
		Use:   "prepare <secret>...",
		Short: "Create the ephemeral key, request the OIDC token, write the request",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			names := splitNames(args)
			if err := runner.SecretNamesValid(names); err != nil {
				return err
			}
			res, err := runner.Prepare(cmd.Context(), env.runnerEnv(cmd), names)
			if err != nil {
				return err
			}
			return env.setOutputs(cmd, "dir", res.Dir, "request-dir", res.RequestDir, "artifact", res.Artifact)
		},
	}

	var (
		dir       string
		timeout   time.Duration
		interval  time.Duration
		configDir string
	)
	wait := &cobra.Command{
		Use:   "wait",
		Short: "Wait for the payload, write the secrets and the acknowledgement",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := runner.Wait(cmd.Context(), env.runnerEnv(cmd), runner.WaitOptions{
				Dir: dir, Timeout: timeout, Interval: interval, ConfigDir: configDir,
			})
			if err != nil {
				return err
			}
			return env.setOutputs(cmd, "secrets-dir", res.SecretsDir, "ack-dir", res.AckDir, "artifact", res.Artifact)
		},
	}
	wait.Flags().StringVar(&dir, "work-dir", "", "the work directory from prepare")
	wait.Flags().DurationVar(&timeout, "timeout", 15*time.Minute, "how long to wait for a maintainer")
	wait.Flags().DurationVar(&interval, "interval", 5*time.Second, "how often to look for the payload during the first minute (then every 15s, after 5 minutes every 30s, to spare the token's rate limit)")
	wait.Flags().StringVar(&configDir, "config-dir", "", "the placet directory in the repository, whose maintainers list at the run's commit decides whose signature the payload may carry (default: $"+runner.EnvConfigDir+", or "+runner.DefaultConfigDir+")")

	cmd.AddCommand(prepare, wait)
	return cmd
}

// splitNames accepts names as separate arguments, comma- or
// whitespace-separated.
func splitNames(args []string) []string {
	var out []string
	for _, a := range args {
		out = append(out, strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })...)
	}
	return out
}

func newCleanupCommand(env *Env) *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Runner side: remove the ephemeral key and the received secrets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runner.Cleanup(env.runnerEnv(cmd), dir)
		},
	}
	cmd.Flags().StringVar(&dir, "work-dir", "", "the work directory from receive prepare")
	return cmd
}
