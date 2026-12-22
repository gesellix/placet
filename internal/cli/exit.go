package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gesellix/placet/internal/deliver"
)

// Exit codes of placet. Anything else that fails exits with ExitError.
const (
	ExitOK          = 0
	ExitError       = 1
	ExitUsage       = 2   // unknown command or flag, wrong arguments
	ExitInterrupted = 130 // Ctrl-C, like shells report SIGINT
)

// usageError marks a mistake on the command line.
type usageError struct{ error }

func (e usageError) Unwrap() error { return e.error }

// usagef is a usageError with a formatted message.
func usagef(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

// group makes cmd a command that only holds others: alone it shows its
// help, and a mistyped subcommand is an error (cobra would show the help
// and exit with 0).
func group(cmd *cobra.Command) *cobra.Command {
	cmd.Args = func(c *cobra.Command, args []string) error {
		if len(args) == 0 {
			return nil
		}
		msg := fmt.Sprintf("unknown command %q for %q", args[0], c.CommandPath())
		if c.SuggestionsMinimumDistance <= 0 {
			c.SuggestionsMinimumDistance = 2
		}
		if similar := c.SuggestionsFor(args[0]); len(similar) > 0 {
			msg += fmt.Sprintf(" (did you mean %s?)", strings.Join(similar, ", "))
		}
		return usagef("%s", msg)
	}
	cmd.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
	return cmd
}

// checkFlags refuses flags given with an empty text or with a number or
// duration that is not positive: an unset variable in a script must not
// silently select the default.
func checkFlags(cmd *cobra.Command, names ...string) error {
	for _, name := range names {
		f := cmd.Flags().Lookup(name)
		if f == nil || !f.Changed {
			continue
		}
		v := f.Value.String()
		switch f.Value.Type() {
		case "string":
			if v == "" {
				return usagef("--%s is empty", name)
			}
		case "duration":
			if d, err := time.ParseDuration(v); err != nil || d <= 0 {
				return usagef("--%s must be longer than 0s", name)
			}
		case "int64":
			if n, err := strconv.ParseInt(v, 10, 64); err != nil || n <= 0 {
				return usagef("--%s must be a positive number", name)
			}
		}
	}
	return nil
}

// Execute runs the command line in args (without the program name) and
// returns the exit code. Errors go to env.Stderr; when running in GitHub
// Actions (GITHUB_ACTIONS=true) also as an error annotation, so the run's
// summary shows the reason and not only "exit code 1".
func Execute(env *Env, args []string, getenv func(string) string) int {
	root := NewRootCommand(env)
	root.SetArgs(args)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })
	wrapArgs(root)
	err := root.Execute()
	if err == nil {
		return ExitOK
	}
	if strings.HasPrefix(err.Error(), "unknown command") {
		err = usageError{err}
	}
	fmt.Fprintln(env.Stderr, "placet:", err)
	if getenv("GITHUB_ACTIONS") == "true" {
		annotate(env.Stdout, err)
	}
	return exitCode(err)
}

func exitCode(err error) int {
	var usage usageError
	switch {
	case errors.As(err, &usage):
		return ExitUsage
	case errors.Is(err, ErrInterrupted), errors.Is(err, deliver.ErrStopped), errors.Is(err, context.Canceled):
		return ExitInterrupted
	default:
		return ExitError
	}
}

// wrapArgs marks argument count errors as usage errors, in every command.
func wrapArgs(cmd *cobra.Command) {
	if args := cmd.Args; args != nil {
		cmd.Args = func(c *cobra.Command, a []string) error {
			if err := args(c, a); err != nil {
				return usageError{err}
			}
			return nil
		}
	}
	for _, c := range cmd.Commands() {
		wrapArgs(c)
	}
}

// annotate writes err as a GitHub Actions error annotation. The workflow
// command format needs %, CR and LF escaped.
func annotate(w io.Writer, err error) {
	msg := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace("placet: " + err.Error())
	fmt.Fprintf(w, "::error::%s\n", msg)
}
