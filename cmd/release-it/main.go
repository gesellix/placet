// Command release-it delivers release secrets into approved CI runs, without
// storing them in GitHub.
package main

import (
	"fmt"
	"os"

	"github.com/gesellix/release-it/internal/cli"
)

// version is set at release builds (tools/release) with -ldflags -X.
var version = "dev"

func main() {
	env := &cli.Env{
		Version:  version,
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
		Prompter: cli.TerminalPrompter{},
	}
	if err := cli.NewRootCommand(env).Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "release-it:", err)
		os.Exit(1)
	}
}
