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

	"github.com/gesellix/placet/internal/awake"
	"github.com/gesellix/placet/internal/deliver"
	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/identity"
	"github.com/gesellix/placet/internal/locked"
	"github.com/gesellix/placet/internal/maintainers"
	"github.com/gesellix/placet/internal/oidc"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/runner"
	"github.com/gesellix/placet/internal/signing"
	"github.com/gesellix/placet/internal/vault"
)

func (p project) deliveryPath() string { return filepath.Join(p.configDir(), "delivery") }

// deliversAs says which placet delivers to which repository, and as whom:
// what a saved terminal log needs to be of use later. It reads the public
// keys only; a problem with them is reported when the payload is signed.
func (e *Env) deliversAs(version string, r github.Repo, l *maintainers.List) string {
	line := fmt.Sprintf("placet %s, repository %s", version, r)
	paths, err := e.identityPaths()
	if err != nil {
		return line
	}
	pub, err := identity.LoadPublic(paths)
	if err != nil || pub.Signing == nil {
		return line
	}
	for _, m := range l.Entries() {
		if m.Signing != nil && m.Signing.Equal(pub.Signing) {
			return fmt.Sprintf("%s, as %s (signing key %s)", line, m.Login, shortKey(pub.Signing.String()))
		}
	}
	return fmt.Sprintf("%s, with a signing key that is not in the maintainers list (%s)", line, shortKey(pub.Signing.String()))
}

func checkDeliverFlags(cmd *cobra.Command) error {
	if err := checkFlags(cmd, "run", "tag", "repo", "timeout", "interval", "follow-timeout", "keep-unlocked"); err != nil {
		return err
	}
	given := cmd.Flags().Changed
	if given("tag") && given("run") {
		return usagef("--tag and --run exclude each other")
	}
	for _, name := range []string{"follow-timeout", "keep-unlocked"} {
		if given(name) && !given("tag") {
			return usagef("--%s works only with --tag", name)
		}
	}
	return nil
}

func newDeliverCommand(env *Env) *cobra.Command {
	var (
		runID         int64
		tag           string
		yes           bool
		repo          string
		timeout       time.Duration
		interval      time.Duration
		followTimeout time.Duration
		keepUnlocked  time.Duration
	)
	cmd := &cobra.Command{
		Use: "deliver",
		Example: `  placet deliver                      # the one run of a profiled workflow (waits for it)
  placet deliver --tag v1.2.3         # every job of every run of a release, one approval
  placet deliver --run 1234567890     # a run chosen by its ID (from its URL)
  placet deliver --repo owner/name    # when the checkout's origin is elsewhere`,
		Short: "Deliver secrets to waiting workflow runs",
		Long: `Deliver the secrets a workflow run asks for, after checking that the run's key
really belongs to it (OIDC token: repository, run, attempt, job, environment,
workflow, ref) and that .placet/delivery allows them for that job.

Without --run, deliver takes the one waiting or running run of a workflow
listed in .placet/delivery, and waits up to --timeout for it to start. It
serves the jobs that ask at that moment. It approves a pending deployment if the
Environment requires reviewers, asks before delivering, publishes the
payload (encrypted to the job's key and signed with your signing key) as a
ref, and removes that ref when done. The job
accepts the payload only if you are in .placet/maintainers at the commit
the run started from.

deliver writes to the repository with your gh login: it creates and deletes
refs/placet/<run>-<attempt>-<check run>, which holds only the encrypted
payload.

With --tag, deliver follows a release: every run of a workflow listed in
.placet/delivery for the tag's commit, also runs that events start later, until
all of them have ended (or --follow-timeout). It shows the profiles that
allow the tag and asks once; then it asks for the passphrases and reads
each secret once, so that a mistake shows before any job waits. That one
approval covers those profiles, that commit, and the attempt of each run
it sees first, each job once; a re-run and anything else is asked for job
by job. Jobs are served as they ask, side by side. Runs started by hand
(workflow_dispatch) count only if they are there when deliver starts, which
then lists them; later ones are skipped (serve them with --run).

While it waits, deliver keeps the computer from sleeping where the system
allows it (macOS, Windows, Linux with logind or elogind); a closed laptop
lid may still put it to sleep.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkDeliverFlags(cmd); err != nil {
				return err
			}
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

			fmt.Fprintln(cmd.OutOrStdout(), env.deliversAs(cmd.Root().Version, r, l))

			// The identity is unlocked once, when first needed: for a secret
			// from the repository vault, or to sign the payload. The
			// decrypted file is kept in locked memory and parsed for each
			// use; deliver may forget it (--keep-unlocked).
			var kept *locked.Value
			unlock := func() (*identity.Identity, error) {
				if kept == nil {
					plain, err := env.decryptIdentity()
					if err != nil {
						return nil, err
					}
					if _, err := identity.Parse(plain); err != nil {
						clear(plain)
						return nil, err
					}
					kept = locked.New(plain)
				}
				var id *identity.Identity
				err := kept.Open(func(p []byte) error {
					var err error
					id, err = identity.Parse(p)
					return err
				})
				return id, err
			}
			commands := env.localRunner(cmd)

			ctx, stop := signal.NotifyContext(cmd.Context(), stopSignals()...)
			defer stop()
			httpClient := &http.Client{Timeout: 30 * time.Second}
			return env.deliver(ctx, deliver.Deps{
				GitHub:      boundGitHub{c: client.WithContext(ctx), repo: r},
				Profiles:    set,
				Vault:       vault.New(p.vaultDir(), r.String()),
				Local:       local,
				Commands:    commands,
				Maintainers: l,
				Identity: func() (age.Identity, error) {
					id, err := unlock()
					if err != nil {
						return nil, err
					}
					return id.Age, nil
				},
				Signer: func() (signing.Signer, error) {
					id, err := unlock()
					if err != nil {
						return signing.Signer{}, err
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
				Out:       cmd.OutOrStdout(),
				KeepAwake: awake.Start,
				Forget: func() {
					kept.Destroy()
					kept = nil
				},
				Limited: func() error {
					if kept != nil {
						if err := kept.Limited(); err != nil {
							return err
						}
					}
					return commands.Limited()
				},
			}, deliver.Options{
				RunID: runID, Tag: tag, Yes: yes, Timeout: timeout, Interval: interval,
				FollowTimeout: followTimeout, ScanInterval: followScan, KeepUnlocked: keepUnlocked,
			})
		},
	}
	cmd.Flags().Int64Var(&runID, "run", 0, "the workflow run ID (default: the one waiting run)")
	cmd.Flags().StringVar(&tag, "tag", "", "follow every run of this tag's commit, with one approval at the start")
	cmd.Flags().DurationVar(&followTimeout, "follow-timeout", 2*time.Hour, "with --tag: how long to follow the release as a whole")
	cmd.Flags().DurationVar(&keepUnlocked, "keep-unlocked", 30*time.Minute, "with --tag: forget the passphrases this long after they were entered; a job that asks later needs them again (set it to how long your release normally takes)")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask before approving and delivering")
	cmd.Flags().StringVar(&repo, "repo", "", "GitHub repository as owner/name (default: the origin remote of the checkout)")
	cmd.Flags().DurationVar(&timeout, "timeout", 15*time.Minute, "how long to wait for the run's request, and again for each job's confirmation")
	cmd.Flags().DurationVar(&interval, "interval", 3*time.Second, "how often to look for the request and the confirmation")
	return cmd
}

// followScan is how often deliver --tag lists the runs of the commit; the
// requests and confirmations of the jobs are polled at --interval.
const followScan = 10 * time.Second

// boundGitHub binds the client to one repository for deliver.
type boundGitHub struct {
	c    *github.Client
	repo github.Repo
}

func (b boundGitHub) RepoID() (string, error)           { return b.c.RepoID(b.repo) }
func (b boundGitHub) Job(id int64) (*github.Job, error) { return b.c.Job(b.repo, id) }
func (b boundGitHub) Run(id int64) (*github.Run, error) { return b.c.Run(b.repo, id) }
func (b boundGitHub) ActiveRuns() ([]github.Run, error) { return b.c.ActiveRuns(b.repo) }
func (b boundGitHub) CommitRuns(sha string) ([]github.Run, error) {
	return b.c.CommitRuns(b.repo, sha)
}
func (b boundGitHub) TagCommit(tag string) (string, error) { return b.c.TagCommit(b.repo, tag) }
func (b boundGitHub) CommitTags(sha string) ([]string, error) {
	return b.c.CommitTags(b.repo, sha)
}
func (b boundGitHub) CreateBlob(data []byte) (string, error) { return b.c.CreateBlob(b.repo, data) }
func (b boundGitHub) CreateRef(ref, sha string) error        { return b.c.CreateRef(b.repo, ref, sha) }
func (b boundGitHub) DeleteRef(ref string) error             { return b.c.DeleteRef(b.repo, ref) }
func (b boundGitHub) RefSHA(ref string) (string, error)      { return b.c.RefSHA(b.repo, ref) }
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
		Version: e.Version,
		Getenv:  e.getenv,
		HTTP:    &http.Client{Timeout: 30 * time.Second},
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
	cmd := group(&cobra.Command{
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
	})

	prepare := &cobra.Command{
		Use:   "prepare <secret>...",
		Short: "Create the ephemeral key, request the OIDC token, write the request",
		Args:  cobra.ArbitraryArgs, // none is reported below, naming the action's input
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
			if err := checkFlags(cmd, "timeout", "interval"); err != nil {
				return err
			}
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
