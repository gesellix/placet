package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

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
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Confirm asks a yes/no question on the terminal; anything but "y" or "yes"
// is no.
func (TerminalPrompter) Confirm(question string) (bool, error) {
	var (
		in  io.Reader
		out io.Writer
	)
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer func() { _ = tty.Close() }()
		in, out = tty, tty
	} else if term.IsTerminal(int(os.Stdin.Fd())) {
		in, out = os.Stdin, os.Stderr
	} else {
		return false, errors.New("a confirmation is needed, but there is no terminal to ask on (pass --yes)")
	}
	if _, err := fmt.Fprintf(out, "%s [y/N] ", question); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}
