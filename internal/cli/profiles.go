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
	cmd := &cobra.Command{
		Use:   "profiles",
		Short: "Check the delivery profiles in " + ConfigDir + "/delivery",
	}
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
environment exists in the repository settings, and that each secret is in
the repository vault or one of your local vaults. Nothing is decrypted.

Job names built from expressions or a matrix cannot be checked from the
workflow file alone; those are reported as warnings.`,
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
			c := &profileChecker{out: cmd.OutOrStdout(), gh: gh, repo: r.String(), vault: vaultNames, local: local, workflows: map[string]*workflowFile{}}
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
	repo             string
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
		inLocal := len(c.local.Find(s)) > 0
		switch {
		case inRepo && inLocal:
			c.fail("secret %s is in the repository vault and a local vault; deliver refuses that", s)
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
	Jobs map[string]struct {
		Name        string    `yaml:"name"`
		Environment yaml.Node `yaml:"environment"`
		Strategy    struct {
			Matrix yaml.Node `yaml:"matrix"`
		} `yaml:"strategy"`
	} `yaml:"jobs"`
}

func (c *profileChecker) checkJob(wf *workflowFile, p *profiles.Profile) {
	var uncertain []string
	ids := make([]string, 0, len(wf.Jobs))
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		job := wf.Jobs[id]
		shown := job.Name
		if shown == "" {
			shown = id
		}
		if strings.Contains(shown, "${{") || (job.Name == "" && !job.Strategy.Matrix.IsZero()) {
			uncertain = append(uncertain, id)
			continue
		}
		if !p.MatchesJob(shown) {
			continue
		}
		env := jobEnvironment(job.Environment)
		switch {
		case env == p.Environment:
			c.ok("job %q uses environment %s", shown, env)
		case strings.Contains(env, "${{"):
			c.warn("job %q chooses its environment by an expression (%s); it must be %s", shown, env, p.Environment)
		case env == "":
			c.fail("job %q has no environment; the profile needs %s", shown, p.Environment)
		default:
			c.fail("job %q uses environment %s, the profile names %s", shown, env, p.Environment)
		}
		return
	}
	if len(uncertain) > 0 {
		c.warn("no job name fits %q for sure; jobs %s have names from a matrix or expressions", p.Job, strings.Join(uncertain, ", "))
		return
	}
	c.fail("no job in %s has a name that fits %q", p.Workflow, p.Job)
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
