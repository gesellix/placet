package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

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
