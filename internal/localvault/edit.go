package localvault

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/gesellix/placet/internal/fsutil"
	"github.com/gesellix/placet/internal/secret"
	"github.com/gesellix/placet/internal/sections"
)

// Addition is an entry to add to a local vaults file.
type Addition struct {
	Vault string
	Name  string
	Args  []string // the command and its arguments
	// Passphrase is the prompt of a vault that is created; for an existing
	// vault it must be empty or what the vault has.
	Passphrase string
	// Create allows to create the vault (and the file) if it is missing.
	Create bool
	// Replace allows to change the command of an existing entry.
	Replace bool
}

// Change is a checked addition that is not written yet, so that the caller
// can try the command first.
type Change struct {
	// Entry is the new entry as it reads back from the changed file.
	Entry    Entry
	NewVault bool
	Replaced bool

	path     string // with symbolic links resolved
	old, new []byte
	perm     os.FileMode
}

// Prepare checks an addition to the file at path, which need not exist.
// Nothing is written before Write.
func Prepare(path string, a Addition) (*Change, error) {
	perm := os.FileMode(0o600)
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	} else if _, lerr := os.Lstat(path); lerr == nil {
		return nil, err // a dangling link
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		fi, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		perm = fi.Mode().Perm()
	}
	c, err := edit(old, a)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.path, c.old, c.perm = path, old, perm
	return c, nil
}

// Write writes the changed file, and creates its directory if needed.
// Comments, order and every other line stay as they are. A symbolic link
// is followed, not replaced. It fails if the file changed since Prepare.
func (c *Change) Write() error {
	now, err := os.ReadFile(c.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !bytes.Equal(now, c.old) {
		return fmt.Errorf("%s was changed in the meantime, nothing was written; try again", c.path)
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(c.path, c.new, c.perm)
}

// edit works out the content of the file with the entry added.
func edit(old []byte, a Addition) (*Change, error) {
	res := &Change{}
	if err := a.validate(); err != nil {
		return nil, err
	}
	command, err := joinCommand(a.Args, runtime.GOOS != "windows")
	if err != nil {
		return nil, err
	}
	entry := "secret " + a.Name + ": " + command

	set := &Set{}
	if len(bytes.TrimSpace(old)) == 0 {
		old = fmt.Appendf(nil, "format: %d\n", FormatVersion)
	} else if set, err = Parse(bytes.NewReader(old)); err != nil {
		return nil, err
	}
	if res.Replaced, err = a.replaces(set); err != nil {
		return nil, err
	}

	eol := "\n"
	if bytes.Contains(old, []byte("\r\n")) {
		eol = "\r\n"
	}
	lines := strings.Split(strings.TrimSuffix(string(old), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}

	i := slices.IndexFunc(set.vaults, func(v *Vault) bool { return v.Name == a.Vault })
	if i < 0 {
		if !a.Create {
			return nil, unknownVault(a.Vault, set)
		}
		res.NewVault = true
		if strings.TrimSpace(lines[len(lines)-1]) != "" {
			lines = append(lines, "")
		}
		lines = append(lines, "[vault "+a.Vault+"]", "type: "+TypeCommand)
		if a.Passphrase != "" {
			lines = append(lines, "passphrase: "+a.Passphrase)
		}
		lines = append(lines, entry)
	} else {
		if have := set.vaults[i].Passphrase; a.Passphrase != "" && a.Passphrase != have {
			return nil, fmt.Errorf("local vault %s exists already with another passphrase prompt (%q); edit the file to change it", a.Vault, have)
		}
		last, existing := locate(lines, i, a.Name)
		if existing >= 0 {
			lines[existing] = entry
		} else {
			lines = slices.Insert(lines, last+1, entry)
		}
	}
	data := []byte(strings.Join(lines, eol) + eol)

	// What was written must read back as what was asked for.
	set, err = Parse(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("the entry cannot be written: %w", err)
	}
	found := set.Find(a.Name)
	if len(found) != 1 || found[0].Vault.Name != a.Vault || found[0].Secret.Command != command {
		return nil, errors.New("the entry cannot be written so that it reads back unchanged")
	}
	res.Entry, res.new = found[0], data
	return res, nil
}

// replaces reports whether the addition changes an existing entry, and
// refuses it if it may not.
func (a Addition) replaces(set *Set) (bool, error) {
	found := set.Find(a.Name)
	for _, e := range found {
		if e.Vault.Name != a.Vault {
			return false, fmt.Errorf("secret %q exists already in local vault %s, and a name can be in one vault only", a.Name, e.Vault.Name)
		}
		if !a.Replace {
			return false, fmt.Errorf("secret %q exists already in local vault %s (pass --replace to overwrite it)", a.Name, a.Vault)
		}
	}
	return len(found) > 0, nil
}

func unknownVault(name string, set *Set) error {
	if len(set.vaults) == 0 {
		return fmt.Errorf("no local vault %q, there are none yet (pass --create to create it)", name)
	}
	names := make([]string, len(set.vaults))
	for i, v := range set.vaults {
		names[i] = v.Name
	}
	return fmt.Errorf("no local vault %q, only %s (pass --create to create it)", name, strings.Join(names, ", "))
}

func (a Addition) validate() error {
	if err := secret.ValidateName(a.Name); err != nil {
		return err
	}
	if !sections.NamePattern.MatchString(a.Vault) {
		return fmt.Errorf("invalid vault name %q: lowercase letters, digits, '_' and '-'", a.Vault)
	}
	if len(a.Args) == 0 || a.Args[0] == "" {
		return fmt.Errorf("secret %s needs a command", a.Name)
	}
	if strings.ContainsAny(a.Passphrase, "\r\n") || strings.TrimSpace(a.Passphrase) != a.Passphrase {
		return errors.New("the passphrase prompt must be one line, without spaces around it")
	}
	return nil
}

// locate finds, in a file that Parse accepts, the last setting of the
// vault with that index, and the line of the secret (-1 if there is none).
func locate(lines []string, vault int, name string) (last, existing int) {
	existing = -1
	cur := -1
	for n, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			cur++
		}
		if cur != vault {
			continue
		}
		last = n
		key, _, _ := strings.Cut(line, ":")
		kind, s, _ := strings.Cut(strings.TrimSpace(key), " ")
		if kind == "secret" && strings.TrimSpace(s) == name {
			existing = n
		}
	}
	return last, existing
}

// joinCommand writes words as a command line that splitCommand splits into
// the same words. A leading '~' stays unquoted, so it is expanded when the
// command runs.
func joinCommand(args []string, posix bool) (string, error) {
	quoted := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, "\r\n") {
			return "", errors.New("an argument of the command contains a line break, which the local vaults file cannot hold")
		}
		quoted[i] = quoteWord(a, posix)
	}
	line := strings.Join(quoted, " ")
	if back, _, err := splitCommand(line, posix); err != nil || !slices.Equal(back, args) {
		return "", errors.New("the command contains characters that the local vaults file cannot hold")
	}
	return line, nil
}

func quoteWord(w string, posix bool) string {
	if rest, ok := strings.CutPrefix(w, "~"); ok {
		if rest == "" {
			return w
		}
		return "~" + quoteWord(rest, posix)
	}
	safe := func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("@%+=:,./_-", r) || r == '\\' && !posix
	}
	if w != "" && !strings.ContainsFunc(w, func(r rune) bool { return !safe(r) }) {
		return w
	}
	if posix {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(w) + `"`
	}
	// Without an escape character, a double quote needs single quotes.
	return `"` + strings.ReplaceAll(w, `"`, `"'"'"`) + `"`
}
