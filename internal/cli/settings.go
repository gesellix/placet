package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"

	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/profiles"
	"github.com/gesellix/placet/internal/settings"
)

func newSettingsCommand(env *Env) *cobra.Command {
	cmd := group(&cobra.Command{
		Use:   "settings",
		Short: "Check and apply the repository settings placet relies on",
	})
	cmd.AddCommand(newSettingsCheckCommand(env), newSettingsPlanCommand(env), newSettingsApplyCommand(env))
	return cmd
}

func newSettingsCheckCommand(env *Env) *cobra.Command {
	var repo string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check whether the repository's settings are safe for deliveries",
		Long: `Compare the settings of the GitHub repository with what the profiles in
` + ConfigDir + `/delivery need: the Environments and the refs they are limited to,
the rulesets for the profiles' tags and branches and for the default branch,
the default permission of GITHUB_TOKEN, and what starts the profiles'
workflows. Nothing is changed.

It exits with 1 if a required setting is missing, too loose, or could not be
read. GitHub shows some settings only to admins of the repository, so an
admin should run this. Lines marked "advice" do not change the exit code.

"placet profiles check" checks the profiles themselves.`,
		Example: `  placet settings check
  placet settings check --repo owner/name`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := settingsOf(cmd, env, repo)
			if err != nil {
				return err
			}
			findings, err := r.read()
			if err != nil {
				return err
			}
			return printCheck(cmd.OutOrStdout(), r.repo, findings)
		},
	}
	addSettingsFlags(cmd, &repo)
	return cmd
}

func newSettingsPlanCommand(env *Env) *cobra.Command {
	var repo string
	cmd := &cobra.Command{
		Use:   "plan",
		Short: "Show which settings to change for safe deliveries",
		Long: `Show what is missing in the settings of the GitHub repository for the
profiles in ` + ConfigDir + `/delivery: each setting to create or tighten, with its
current and new value, what stays as it is, what could not be read, and what
needs a decision or a change in your files. Nothing is changed.

Existing rules that have the same effect count, whatever their name. The plan
never removes or loosens a rule.

It exits with 0 also when there is something to change; use "placet settings
check" in scripts.`,
		Example: `  placet settings plan
  placet settings plan --repo owner/name`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := settingsOf(cmd, env, repo)
			if err != nil {
				return err
			}
			findings, err := r.read()
			if err != nil {
				return err
			}
			if n := printPlan(cmd.OutOrStdout(), r.repo, findings); n > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "Nothing was changed; placet settings apply creates or tightens these.")
			}
			return nil
		},
	}
	addSettingsFlags(cmd, &repo)
	return cmd
}

func newSettingsApplyCommand(env *Env) *cobra.Command {
	var repo string
	cmd := withYes(&cobra.Command{
		Use:   "apply",
		Short: "Create or tighten the settings that safe deliveries need",
		Long: `Show the same plan as "placet settings plan", ask, make its changes, and check
the settings again. It exits with 1 if a problem remains.

It only creates or tightens settings, and never removes or loosens a rule.
What the plan leaves to you stays as it is. If a required setting cannot be
read, or the settings change while it asks, it stops before changing
anything. Run it as an admin of the repository.`,
		Example: `  placet settings apply
  placet settings apply --repo owner/name`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := settingsOf(cmd, env, repo)
			if err != nil {
				return err
			}
			return r.apply(cmd, env)
		},
	})
	addSettingsFlags(cmd, &repo)
	return cmd
}

func addSettingsFlags(cmd *cobra.Command, repo *string) {
	cmd.Flags().StringVar(repo, "repo", "", "GitHub repository as owner/name (default: the origin remote of the checkout)")
}

// loadProfiles reads the project's delivery profiles.
func loadProfiles(p project) (*profiles.Set, error) {
	set, err := profiles.Load(p.deliveryPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no %s: add a profile for the job that receives secrets, for example:\n\n%s", p.deliveryPath(), deliveryTemplate)
	}
	return set, err
}

// repoSettings are the settings of a repository and what they have to fit.
type repoSettings struct {
	gh   GitHub
	repo github.Repo
	set  *profiles.Set
}

func settingsOf(cmd *cobra.Command, env *Env, repo string) (*repoSettings, error) {
	p, err := findProject(cmd, env)
	if err != nil {
		return nil, err
	}
	set, err := loadProfiles(p)
	if err != nil {
		return nil, err
	}
	r, err := p.repo(repo)
	if err != nil {
		return nil, err
	}
	gh, err := env.github()
	if err != nil {
		return nil, err
	}
	return &repoSettings{gh: gh, repo: r, set: set}, nil
}

func (r *repoSettings) read() ([]settings.Finding, error) {
	return settings.Check(r.gh, r.repo, r.set)
}

func (r *repoSettings) apply(cmd *cobra.Command, env *Env) error {
	out := cmd.OutOrStdout()
	findings, err := r.read()
	if err != nil {
		return err
	}
	n := printPlan(out, r.repo, findings)
	// It might be there already, only not visible.
	if u := unreadCount(findings); u > 0 {
		return fmt.Errorf("%d required setting(s) of %s could not be read; nothing was changed", u, r.repo)
	}
	if n > 0 {
		fmt.Fprintln(out)
		if err := env.confirm(cmd, fmt.Sprintf("Make %d change(s) to the settings of %s?", n, r.repo)); err != nil {
			return err
		}
		now, err := r.read()
		if err != nil {
			return fmt.Errorf("%w; nothing was changed", err)
		}
		if !reflect.DeepEqual(findings, now) {
			return fmt.Errorf("the settings of %s changed since the plan was made; nothing was changed, run the command again", r.repo)
		}
		made := 0
		for _, f := range findings {
			if f.Change == nil {
				continue
			}
			if err := f.Change.Apply(r.gh, r.repo); err != nil {
				return fmt.Errorf("%s: %w (%d of %d changes were made before it; placet settings plan shows what is left)", f.Change.What, err, made, n)
			}
			made++
			fmt.Fprintf(out, "  done  %s\n", f.Change.What)
		}
		if findings, err = r.read(); err != nil {
			return fmt.Errorf("the changes were made, but checking them failed: %w", err)
		}
	}
	fmt.Fprintln(out)
	return printCheck(out, r.repo, findings)
}

func unreadCount(findings []settings.Finding) int {
	n := 0
	for _, f := range findings {
		if f.Level == settings.Unread {
			n++
		}
	}
	return n
}

func printCheck(out io.Writer, repo github.Repo, findings []settings.Finding) error {
	labels := map[settings.Level]string{settings.OK: "ok", settings.Problem: "error", settings.Unread: "error", settings.Advice: "advice"}
	fmt.Fprintf(out, "Settings of %s\n", repo)
	count := map[settings.Level]int{}
	for _, f := range findings {
		count[f.Level]++
		fmt.Fprintf(out, "  %-7s  %s\n", labels[f.Level], f.Text)
	}
	fmt.Fprintln(out)
	if n := count[settings.Problem] + count[settings.Unread]; n > 0 {
		if u := count[settings.Unread]; u > 0 {
			return fmt.Errorf("%d problem(s) in the settings of %s, %d of them could not be read; placet settings plan shows what to change", n, repo, u)
		}
		return fmt.Errorf("%d problem(s) in the settings of %s; placet settings plan shows what to change", n, repo)
	}
	fmt.Fprintf(out, "The settings are fine")
	if n := count[settings.Advice]; n > 0 {
		fmt.Fprintf(out, ", with %d line(s) of advice", n)
	}
	fmt.Fprintln(out, ".")
	return nil
}

// printPlan returns the number of changes in the plan.
func printPlan(out io.Writer, repo github.Repo, findings []settings.Finding) int {
	var changes []*settings.Change
	var unread, byHand, advice, stays []settings.Finding
	for _, f := range findings {
		switch {
		case f.Change != nil:
			changes = append(changes, f.Change)
		case f.Level == settings.Unread:
			unread = append(unread, f)
		case f.Level == settings.Problem:
			byHand = append(byHand, f)
		case f.Level == settings.Advice:
			advice = append(advice, f)
		default:
			stays = append(stays, f)
		}
	}
	fmt.Fprintf(out, "Plan for the settings of %s\n", repo)
	if len(changes) > 0 {
		fmt.Fprintln(out, "\nTo create or tighten:")
		for _, c := range changes {
			fmt.Fprintf(out, "  + %s\n      now:  %s\n      new:  %s\n", c.What, c.Now, c.New)
			if c.Note != "" {
				fmt.Fprintf(out, "      note: %s\n", c.Note)
			}
		}
	}
	list := func(title, mark string, fs []settings.Finding) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(out, "\n%s:\n", title)
		for _, f := range fs {
			fmt.Fprintf(out, "  %s %s\n", mark, f.Text)
			if f.ByHand != "" {
				fmt.Fprintf(out, "      %s\n", f.ByHand)
			}
		}
	}
	list("Unknown, could not be read", "?", unread)
	list("Needs a decision or a change in your files", "!", byHand)
	list("Advice, not required", "-", advice)
	list("Stays as it is", "=", stays)
	fmt.Fprintf(out, "\n%d to create or tighten, %d unknown, %d to do by hand.\n", len(changes), len(unread), len(byHand))
	return len(changes)
}
