package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/localvault"
	"github.com/gesellix/placet/internal/profiles"
)

// deliveryTemplate is what init suggests for .placet/delivery.
const deliveryTemplate = `format: 1

# One section per job that receives secrets.
[release]
workflow:      .github/workflows/release.yml
job:           sign
environment:   release
ref:           refs/tags/v*
secrets:       signing-key signing-key-password
protected-ref: true
`

func newProfilesCommand(env *Env) *cobra.Command {
	cmd := group(&cobra.Command{
		Use:   "profiles",
		Short: "Check the delivery profiles in " + ConfigDir + "/delivery",
	})
	cmd.AddCommand(newProfilesCheckCommand(env))
	return cmd
}

func newProfilesCheckCommand(env *Env) *cobra.Command {
	var repo string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check the profiles against the repository and the vaults",
		Long: `Check ` + ConfigDir + `/delivery before a release needs it: that it parses,
that each profile's workflow file exists on the default branch, that a job
there fits the job pattern and uses the profile's environment, that the
environment exists in the repository settings, that no job fits two
profiles, and that each secret is in exactly one of the repository vault and
your local vaults. Nothing is decrypted.

A job that calls a workflow of this repository (uses: ./.github/workflows/...)
is checked with the jobs of that workflow, which GitHub names
"<caller> / <called>". Job names built from expressions or a matrix, and the
jobs of workflows in other repositories, cannot be checked from the files
alone; those are reported as warnings.`,
		Example: `  placet profiles check
  placet profiles check --repo owner/name`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := findProject(cmd, env)
			if err != nil {
				return err
			}
			set, err := profiles.Load(p.deliveryPath())
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("no %s: add a profile for the job that receives secrets, for example:\n\n%s", p.deliveryPath(), deliveryTemplate)
			}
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
			vaultNames, err := p.vault().List()
			if err != nil {
				return err
			}
			local, err := p.localVaults(cmd)
			if err != nil {
				return err
			}
			c := &profileChecker{out: cmd.OutOrStdout(), gh: gh, repo: r, set: set, vault: vaultNames, local: local, workflows: map[string]*workflowFile{}}
			for _, prof := range set.Profiles() {
				c.check(prof)
			}
			if c.errors > 0 {
				return fmt.Errorf("%d problem(s) in %s", c.errors, p.deliveryPath())
			}
			fmt.Fprintf(c.out, "\n%d profile(s) fine", len(set.Profiles()))
			if c.warnings > 0 {
				fmt.Fprintf(c.out, ", %d warning(s)", c.warnings)
			}
			fmt.Fprintln(c.out, ".")
			return nil
		},
	}
	cmd.Flags().StringVar(&repo, "repo", "", "GitHub repository as owner/name (default: the origin remote of the checkout)")
	return cmd
}

type profileChecker struct {
	out              io.Writer
	gh               GitHub
	repo             github.Repo
	set              *profiles.Set
	vault            []string
	local            *localvault.Set
	workflows        map[string]*workflowFile // nil: missing or unreadable
	errors, warnings int
}

func (c *profileChecker) ok(format string, args ...any) {
	fmt.Fprintf(c.out, "  ok       "+format+"\n", args...)
}

func (c *profileChecker) warn(format string, args ...any) {
	c.warnings++
	fmt.Fprintf(c.out, "  warning  "+format+"\n", args...)
}

func (c *profileChecker) fail(format string, args ...any) {
	c.errors++
	fmt.Fprintf(c.out, "  error    "+format+"\n", args...)
}

func (c *profileChecker) check(p *profiles.Profile) {
	fmt.Fprintf(c.out, "[%s]\n", p.Name)
	if wf := c.workflow(p.Workflow); wf != nil {
		c.ok("workflow %s exists on the default branch", p.Workflow)
		c.checkJob(wf, p)
	}
	switch exists, err := c.gh.EnvironmentExists(c.repo, p.Environment); {
	case err != nil:
		c.warn("environment %s: could not check: %v", p.Environment, err)
	case exists:
		c.ok("environment %s exists", p.Environment)
	default:
		c.fail("environment %s does not exist in %s (Settings, Environments)", p.Environment, c.repo)
	}
	for _, s := range p.Secrets {
		inRepo := slices.Contains(c.vault, s)
		local := c.local.Find(s)
		inLocal := len(local) > 0
		switch {
		case inRepo && inLocal:
			c.fail("secret %s is in the repository vault and a local vault; deliver refuses that", s)
		case len(local) > 1:
			var names []string
			for _, e := range local {
				names = append(names, e.Vault.Name)
			}
			c.fail("secret %s is in several of your local vaults (%s); deliver refuses that", s, strings.Join(names, ", "))
		case inRepo:
			c.ok("secret %s is in the repository vault", s)
		case inLocal:
			c.ok("secret %s is in your local vaults (other maintainers need it in theirs)", s)
		default:
			// Another maintainer may have it in a local vault of theirs.
			c.warn("secret %s is in neither the repository vault nor your local vaults (a typo, or another maintainer's local vault?)", s)
		}
	}
}

func (c *profileChecker) workflow(path string) *workflowFile {
	if wf, seen := c.workflows[path]; seen {
		if wf == nil {
			c.fail("workflow %s: see above", path)
		}
		return wf
	}
	data, err := c.gh.FileAt(c.repo, path)
	var wf *workflowFile
	switch {
	case errors.Is(err, github.ErrNotFound):
		c.fail("workflow %s does not exist on the default branch of %s", path, c.repo)
	case err != nil:
		c.fail("workflow %s: %v", path, err)
	default:
		wf = &workflowFile{}
		if err := yaml.Unmarshal(data, wf); err != nil {
			c.fail("workflow %s does not parse: %v", path, err)
			wf = nil
		}
	}
	c.workflows[path] = wf
	return wf
}

// workflowFile is the part of a workflow file the check reads.
type workflowFile struct {
	Jobs map[string]workflowJob `yaml:"jobs"`
}

type workflowJob struct {
	Name        string    `yaml:"name"`
	Uses        string    `yaml:"uses"`
	Environment yaml.Node `yaml:"environment"`
	Strategy    struct {
		Matrix yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
}

// shownName is the name GitHub shows for the job, and whether the file
// alone tells it: a name with an expression, or a matrix job without a
// name (GitHub appends the matrix values), does not.
func (j workflowJob) shownName(id string) (string, bool) {
	if strings.Contains(j.Name, "${{") || (j.Name == "" && !j.Strategy.Matrix.IsZero()) {
		return "", false
	}
	if j.Name == "" {
		return id, true
	}
	return j.Name, true
}

// jobCandidate is a job that may receive secrets: a job of the workflow,
// or a job of a workflow it calls (GitHub shows it as "caller / called").
type jobCandidate struct {
	id    string // the job ID, "caller/called" for a called workflow's job
	shown string // the name GitHub shows; "" when the file does not tell it
	env   string
}

// candidates lists the jobs of wf, and for a job that calls a workflow of
// this repository (uses: ./.github/workflows/x.yml), the jobs of that
// workflow, one level deep. Calls of workflows in other repositories are
// returned apart: their jobs cannot be read from here.
func (c *profileChecker) candidates(wf *workflowFile) (jobs []jobCandidate, remote []string) {
	ids := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		job := wf.Jobs[id]
		shown, known := job.shownName(id)
		switch {
		case job.Uses == "":
			if !known {
				shown = ""
			}
			jobs = append(jobs, jobCandidate{id: id, shown: shown, env: jobEnvironment(job.Environment)})
		case strings.HasPrefix(job.Uses, "./"):
			called := c.workflow(strings.TrimPrefix(job.Uses, "./"))
			if called == nil {
				continue
			}
			calledIDs := make([]string, 0, len(called.Jobs))
			for cid := range called.Jobs {
				calledIDs = append(calledIDs, cid)
			}
			slices.Sort(calledIDs)
			for _, cid := range calledIDs {
				cjob := called.Jobs[cid]
				cshown, cknown := cjob.shownName(cid)
				full := ""
				if known && cknown && cjob.Uses == "" {
					full = shown + " / " + cshown
				}
				jobs = append(jobs, jobCandidate{id: id + "/" + cid, shown: full, env: jobEnvironment(cjob.Environment)})
			}
		default:
			remote = append(remote, id)
		}
	}
	return jobs, remote
}

func (c *profileChecker) checkJob(wf *workflowFile, p *profiles.Profile) {
	jobs, remote := c.candidates(wf)
	var uncertain []string
	var fitting []jobCandidate
	served := false // a fitting job has the profile's environment, or may have
	for _, job := range jobs {
		switch {
		case job.shown == "":
			uncertain = append(uncertain, job.id)
		case p.MatchesJob(job.shown):
			fitting = append(fitting, job)
			served = served || job.env == p.Environment || strings.Contains(job.env, "${{")
		}
	}
	// A pattern may fit jobs that never ask for secrets, so a job with
	// another environment is a problem only when no other job fits.
	mismatch := c.fail
	if served {
		mismatch = c.warn
	}
	for _, job := range fitting {
		switch {
		case job.env == p.Environment:
			c.ok("job %q uses environment %s", job.shown, job.env)
		case strings.Contains(job.env, "${{"):
			c.warn("job %q chooses its environment by an expression (%s); it must be %s", job.shown, job.env, p.Environment)
		case job.env == "":
			mismatch("job %q has no environment; the profile needs %s", job.shown, p.Environment)
		default:
			mismatch("job %q uses environment %s, the profile names %s", job.shown, job.env, p.Environment)
		}
		if all := c.set.Match(p.Workflow, job.shown); len(all) > 1 {
			var names []string
			for _, o := range all {
				names = append(names, "["+o.Name+"]")
			}
			c.fail("job %q fits several profiles (%s); deliver refuses that", job.shown, strings.Join(names, ", "))
		}
	}
	if len(fitting) > 0 {
		return
	}
	switch {
	case len(uncertain) > 0:
		c.warn("no job name fits %q for sure; jobs %s have names from a matrix or expressions", p.Job, strings.Join(uncertain, ", "))
	case len(remote) > 0:
		c.warn("no job name fits %q for sure; jobs %s call workflows of other repositories, whose jobs this check cannot read", p.Job, strings.Join(remote, ", "))
	default:
		c.fail("no job in %s has a name that fits %q", p.Workflow, p.Job)
	}
}

// jobEnvironment reads "environment: name" or "environment: {name: ...}".
func jobEnvironment(n yaml.Node) string {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "name" {
				return n.Content[i+1].Value
			}
		}
	}
	return ""
}
