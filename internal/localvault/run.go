package localvault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// MaxValueSize bounds what a command may print; larger output aborts.
const MaxValueSize = 16 << 20

// Runner runs the commands of local vaults. It asks for each vault's
// passphrase at most once, and only when a command of that vault runs.
type Runner struct {
	// Prompt asks for a passphrase without echo.
	Prompt func(prompt string) (string, error)
	// Stdin is what commands without a passphrase inherit (default
	// os.Stdin); Stderr is where every command's standard error goes
	// (default os.Stderr).
	Stdin  io.Reader
	Stderr io.Writer
	// Home returns the home directory for '~' (default os.UserHomeDir).
	Home func() (string, error)
	// MaxSize overrides MaxValueSize.
	MaxSize int

	passphrases map[string][]byte
}

// Close wipes the remembered passphrases.
func (r *Runner) Close() {
	for k, p := range r.passphrases {
		clear(p)
		delete(r.passphrases, k)
	}
}

func (r *Runner) passphrase(v *Vault) ([]byte, error) {
	if p, ok := r.passphrases[v.Name]; ok {
		return p, nil
	}
	if r.Prompt == nil {
		return nil, errors.New("a passphrase is needed, but there is no way to ask")
	}
	s, err := r.Prompt(v.Passphrase + ": ")
	if err != nil {
		return nil, err
	}
	p := append([]byte(s), '\n')
	if r.passphrases == nil {
		r.passphrases = map[string][]byte{}
	}
	r.passphrases[v.Name] = p
	return p, nil
}

// limited collects output and cancels the command when it grows too large.
type limited struct {
	buf    bytes.Buffer
	max    int
	cancel context.CancelFunc
	over   bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		l.over = true
		l.cancel()
		return 0, errors.New("output too large")
	}
	return l.buf.Write(p)
}

// Get runs the command of a secret and returns its standard output,
// unchanged. The output is never logged; errors carry no output.
func (r *Runner) Get(ctx context.Context, v *Vault, s *Secret) ([]byte, error) {
	args, err := r.expand(s)
	if err != nil {
		return nil, fmt.Errorf("secret %s of vault %s: %w", s.Name, v.Name, err)
	}
	var pass []byte
	if v.Passphrase != "" {
		if pass, err = r.passphrase(v); err != nil {
			return nil, err
		}
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	limit := r.MaxSize
	if limit <= 0 {
		limit = MaxValueSize
	}
	out := &limited{max: limit, cancel: cancel}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdout = out
	cmd.Stderr = r.Stderr
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	switch {
	case pass != nil:
		cmd.Stdin = bytes.NewReader(pass)
	case r.Stdin != nil:
		cmd.Stdin = r.Stdin
	default:
		cmd.Stdin = os.Stdin
	}
	if err := cmd.Run(); err != nil {
		switch {
		case out.over:
			return nil, fmt.Errorf("secret %s of vault %s: the command printed more than %d bytes", s.Name, v.Name, limit)
		case parent.Err() != nil:
			return nil, fmt.Errorf("secret %s of vault %s: %w", s.Name, v.Name, parent.Err())
		}
		return nil, fmt.Errorf("secret %s of vault %s: command %q failed: %w", s.Name, v.Name, args[0], err)
	}
	return out.buf.Bytes(), nil
}

// expand applies the '~' rule: a word starting with an unquoted '~' or
// '~/' (or '~\' on Windows) gets the home directory.
func (r *Runner) expand(s *Secret) ([]string, error) {
	args := append([]string(nil), s.Args...)
	for i, a := range args {
		if !s.tilde[i] {
			continue
		}
		if !isHomeWord(a) {
			continue
		}
		home := r.Home
		if home == nil {
			home = os.UserHomeDir
		}
		h, err := home()
		if err != nil {
			return nil, fmt.Errorf("expand ~: %w", err)
		}
		args[i] = filepath.Join(h, a[1:])
	}
	return args, nil
}

func isHomeWord(a string) bool {
	return a == "~" || strings.HasPrefix(a, "~/") || (os.PathSeparator == '\\' && strings.HasPrefix(a, `~\`))
}
