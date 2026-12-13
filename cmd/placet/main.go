// Command placet delivers release secrets into approved CI runs, without
// storing them in GitHub.
package main

import (
	"os"

	"github.com/gesellix/placet/internal/cli"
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
		Getenv:   os.Getenv,
	}
	os.Exit(cli.Execute(env, os.Args[1:], os.Getenv))
}
