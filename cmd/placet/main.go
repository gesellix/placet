// Command placet delivers release secrets into approved CI runs, without
// storing them in GitHub.
package main

import (
	"os"
	"runtime/debug"

	"github.com/gesellix/placet/internal/cli"
)

// version is set at release builds (tools/release) with -ldflags -X.
var version = "dev"

// buildVersion is the module version of a "go install ...@vX.Y.Z" build,
// when the release build did not set one.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	env := &cli.Env{
		Version:  buildVersion(),
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
		Prompter: cli.TerminalPrompter{},
		Getenv:   os.Getenv,
	}
	os.Exit(cli.Execute(env, os.Args[1:], os.Getenv))
}
