package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// ErrNoTerminal is returned when a prompt has no terminal to ask on.
var ErrNoTerminal = errors.New("no terminal to ask on")

// TerminalPrompter reads secrets from the controlling terminal, so that
// stdin stays free for piped input (for example placet vault add).
type TerminalPrompter struct{}

// ReadSecret prints prompt to the terminal and reads a line without echo.
func (TerminalPrompter) ReadSecret(prompt string) ([]byte, error) {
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
		return nil, errors.New("a passphrase is needed, but there is no terminal to ask on")
	}
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return nil, err
	}
	state, _ := term.GetState(fd)
	b, err := interruptible(func() ([]byte, error) { return term.ReadPassword(fd) }, func() {
		// ReadPassword restores echo only when it returns.
		if state != nil {
			_ = term.Restore(fd, state)
		}
	})
	fmt.Fprintln(out)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ErrInterrupted is returned when the user presses Ctrl-C at a prompt.
var ErrInterrupted = errors.New("interrupted")

// interruptible runs a blocking terminal read and returns ErrInterrupted
// as soon as SIGINT arrives, after restore. Without this, Ctrl-C is lost
// while deliver handles SIGINT itself (to remove its payload ref), and
// other commands would end with the terminal's echo still off. The read
// goes on in the background until the process ends.
func interruptible(read func() ([]byte, error), restore func()) ([]byte, error) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := read()
		done <- result{b, err}
	}()
	select {
	case r := <-done:
		return r.b, r.err
	case <-sig:
		restore()
		return nil, ErrInterrupted
	}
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
		return false, fmt.Errorf("a confirmation is needed, but there is %w", ErrNoTerminal)
	}
	if _, err := fmt.Fprintf(out, "%s [y/N] ", question); err != nil {
		return false, err
	}
	line, err := interruptible(func() ([]byte, error) {
		s, err := bufio.NewReader(in).ReadString('\n')
		return []byte(s), err
	}, func() { fmt.Fprintln(out) })
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(string(line)))
	return answer == "y" || answer == "yes", nil
}

// withYes adds --yes to a command that asks before changing something.
func withYes(cmd *cobra.Command) *cobra.Command {
	cmd.Flags().Bool("yes", false, "do not ask")
	return cmd
}

// confirm asks unless --yes was given. Without a terminal it says how to
// skip the question.
func (e *Env) confirm(cmd *cobra.Command, question string) error {
	if yes, _ := cmd.Flags().GetBool("yes"); yes {
		return nil
	}
	ok, err := e.Prompter.Confirm(question)
	if errors.Is(err, ErrNoTerminal) {
		return fmt.Errorf("%w (pass --yes)", err)
	}
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("stopped, nothing was changed")
	}
	return nil
}
