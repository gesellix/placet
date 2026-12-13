package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/deliver"
)

func TestExecuteExitCodes(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want int
	}{
		"ok":              {[]string{"--version"}, ExitOK},
		"unknown command": {[]string{"nonsense"}, ExitUsage},
		"unknown flag":    {[]string{"recipient", "--nonsense"}, ExitUsage},
		"arguments":       {[]string{"vault", "remove"}, ExitUsage},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			env := &Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Prompter: &fixedPrompter{}}
			if got := Execute(env, tc.args, func(string) string { return "" }); got != tc.want {
				t.Fatalf("exit %d, want %d (%s)", got, tc.want, errOut.String())
			}
			if strings.Contains(out.String(), "::error::") {
				t.Fatal("annotation outside GitHub Actions")
			}
		})
	}
}

func TestExitCodeOfInterruptions(t *testing.T) {
	for _, err := range []error{ErrInterrupted, fmt.Errorf("%w, nothing was delivered", deliver.ErrStopped), fmt.Errorf("wait: %w", context.Canceled)} {
		if got := exitCode(err); got != ExitInterrupted {
			t.Errorf("%v: %d", err, got)
		}
	}
	if got := exitCode(errors.New("x")); got != ExitError {
		t.Errorf("plain error: %d", got)
	}
}

func TestExecuteAnnotatesInActions(t *testing.T) {
	var out, errOut bytes.Buffer
	env := &Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut, Prompter: &fixedPrompter{}}
	getenv := func(k string) string {
		if k == "GITHUB_ACTIONS" {
			return "true"
		}
		return ""
	}
	Execute(env, []string{"nonsense"}, getenv)
	if !strings.HasPrefix(out.String(), `::error::placet: unknown command "nonsense"`) {
		t.Fatalf("%q", out.String())
	}
	var w bytes.Buffer
	annotate(&w, errors.New("100% broken\nsecond line"))
	if w.String() != "::error::placet: 100%25 broken%0Asecond line\n" {
		t.Fatalf("%q", w.String())
	}
}
