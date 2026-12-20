package localvault

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/gesellix/placet/internal/locked"
	"github.com/gesellix/placet/internal/secret"
)

// MaxValueSize bounds what a command may print; larger output aborts.
const MaxValueSize = secret.MaxValueSize

// Runner runs the commands of local vaults. It asks for each vault's
// passphrase at most once, and only when a command of that vault runs.
type Runner struct {
	// Prompt asks for a passphrase without echo. The Runner takes over the
	// returned slice and wipes it.
	Prompt func(prompt string) ([]byte, error)
	// Stdin is what commands without a passphrase inherit (default
	// os.Stdin); Stderr is where every command's standard error goes
	// (default os.Stderr).
	Stdin  io.Reader
	Stderr io.Writer
	// Home returns the home directory for '~' (default os.UserHomeDir).
	Home func() (string, error)
	// MaxSize overrides MaxValueSize.
	MaxSize int

	// passphrases are kept in locked memory (best effort, see
	// internal/locked), with the line break a command reads after them.
	passphrases map[string]*locked.Value
}

// Close wipes the remembered passphrases.
func (r *Runner) Close() {
	for k, p := range r.passphrases {
		p.Destroy()
		delete(r.passphrases, k)
	}
}

// Limited returns why a remembered passphrase is in plain memory, nil when
// all are in locked memory.
func (r *Runner) Limited() error {
	for _, p := range r.passphrases {
		if err := p.Limited(); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) passphrase(v *Vault) (*locked.Value, error) {
	if p, ok := r.passphrases[v.Name]; ok {
		return p, nil
	}
	if r.Prompt == nil {
		return nil, errors.New("a passphrase is needed, but there is no way to ask")
	}
	s, err := r.Prompt(v.Passphrase + ": ")
	if err != nil {
		clear(s)
		return nil, err
	}
	// One allocation of the final size, so no grown copy is left behind.
	p := make([]byte, len(s)+1)
	copy(p, s)
	p[len(s)] = '\n'
	clear(s)
	if r.passphrases == nil {
		r.passphrases = map[string]*locked.Value{}
	}
	kept := locked.New(p) // wipes p
	r.passphrases[v.Name] = kept
	return kept, nil
}

// forget wipes and drops the remembered passphrase of a vault, so that the
// next command of the vault asks again.
func (r *Runner) forget(v *Vault) {
	if p, ok := r.passphrases[v.Name]; ok {
		p.Destroy()
		delete(r.passphrases, v.Name)
	}
}

// secretBuffer collects a command's output. When it has to grow, it wipes
// the old backing array, so no stale copy of the value stays in memory.
type secretBuffer struct {
	b []byte
}

// readFrom reads r to the end into the buffer, directly into its spare
// capacity (no intermediate buffer). It stops with over == true as soon as
// more than limit bytes have arrived.
func (s *secretBuffer) readFrom(r io.Reader, limit int) (over bool, err error) {
	for {
		if cap(s.b)-len(s.b) < 512 {
			s.grow(limit)
		}
		n, err := r.Read(s.b[len(s.b):cap(s.b)])
		s.b = s.b[:len(s.b)+n]
		if len(s.b) > limit {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

func (s *secretBuffer) grow(limit int) {
	size := max(4096, 2*cap(s.b))
	if size > limit+512 {
		size = limit + 512
	}
	nb := make([]byte, len(s.b), size)
	copy(nb, s.b)
	clear(s.b[:cap(s.b)])
	s.b = nb
}

// wipe clears the buffer's content.
func (s *secretBuffer) wipe() {
	clear(s.b[:cap(s.b)])
	s.b = nil
}

// Get runs the command of a secret and returns its standard output,
// unchanged. The output is never logged; errors carry no output. The caller
// wipes the returned value (clear) when it is done with it. When the
// command fails, the vault's remembered passphrase is forgotten, so the next
// secret of that vault asks again.
func (r *Runner) Get(ctx context.Context, v *Vault, s *Secret) ([]byte, error) {
	args, err := r.expand(s)
	if err != nil {
		return nil, fmt.Errorf("secret %s of vault %s: %w", s.Name, v.Name, err)
	}
	if v.Passphrase == "" {
		return r.run(ctx, v, s, args, nil, false)
	}
	pass, err := r.passphrase(v)
	if err != nil {
		return nil, err
	}
	var value []byte
	err = pass.Open(func(p []byte) error {
		var err error
		value, err = r.run(ctx, v, s, args, p, true)
		return err
	})
	if err != nil {
		// The passphrase may have been the wrong one: the next secret of
		// this vault asks again.
		r.forget(v)
	}
	return value, err
}

// run runs the command; with hasPass, it gets pass on its standard input.
// pass is only valid during run (it is the plain view of a locked value).
func (r *Runner) run(ctx context.Context, v *Vault, s *Secret, args []string, pass []byte, hasPass bool) ([]byte, error) {
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	limit := r.MaxSize
	if limit <= 0 {
		limit = MaxValueSize
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stderr = r.Stderr
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	// The passphrase goes through a pipe of our own, written straight from
	// the locked buffer: with a reader as Stdin, os/exec would copy it
	// through an internal buffer that cannot be wiped.
	var passDone chan error
	var passRead *os.File // our copy of the pipe's read end, closed once the command has its own
	defer func() {
		if passRead != nil {
			_ = passRead.Close()
		}
	}()
	switch {
	case hasPass:
		pr, pw, err := os.Pipe()
		if err != nil {
			return nil, fmt.Errorf("secret %s of vault %s: %w", s.Name, v.Name, err)
		}
		passRead = pr
		passDone = make(chan error, 1)
		go func() {
			_, err := pw.Write(pass)
			passDone <- errors.Join(err, pw.Close())
		}()
		defer func() { <-passDone }()
		cmd.Stdin = pr
	case r.Stdin != nil:
		cmd.Stdin = r.Stdin
	default:
		cmd.Stdin = os.Stdin
	}
	// Read the pipe ourselves: with cmd.Stdout set to a writer, os/exec
	// copies through an internal buffer that cannot be wiped.
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("secret %s of vault %s: %w", s.Name, v.Name, err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("secret %s of vault %s: command %q failed: %w", s.Name, v.Name, args[0], err)
	}
	// A command that exits without reading makes the write fail instead of
	// block.
	if passRead != nil {
		_ = passRead.Close()
		passRead = nil
	}
	var out secretBuffer
	over, readErr := out.readFrom(pipe, limit)
	if over || readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	switch {
	case over:
		out.wipe()
		return nil, fmt.Errorf("secret %s of vault %s: the command printed more than %d bytes", s.Name, v.Name, limit)
	case parent.Err() != nil:
		out.wipe()
		return nil, fmt.Errorf("secret %s of vault %s: %w", s.Name, v.Name, parent.Err())
	case readErr != nil:
		out.wipe()
		return nil, fmt.Errorf("secret %s of vault %s: read the output: %w", s.Name, v.Name, readErr)
	case waitErr != nil:
		out.wipe()
		return nil, fmt.Errorf("secret %s of vault %s: command %q failed: %w", s.Name, v.Name, args[0], waitErr)
	}
	return out.b, nil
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
