package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// TerminalPrompter reads secrets from the controlling terminal, so that
// stdin stays free for piped input (for example release-it vault add).
type TerminalPrompter struct{}

// ReadSecret prints prompt to the terminal and reads a line without echo.
func (TerminalPrompter) ReadSecret(prompt string) (string, error) {
	var (
		fd  int
		out io.Writer
	)
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer func() { _ = tty.Close() }()
		fd, out = int(tty.Fd()), tty
	} else if term.IsTerminal(int(os.Stdin.Fd())) {
		// No /dev/tty (Windows): use stdin when it is the console.
		fd, out = int(os.Stdin.Fd()), os.Stderr
	} else {
		return "", errors.New("a passphrase is needed, but there is no terminal to ask on")
	}
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return "", err
	}
	b, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
