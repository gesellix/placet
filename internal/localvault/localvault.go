// Package localvault reads a maintainer's local vaults: secrets that
// deliver takes from the output of a command (for example a password
// manager CLI) instead of the repository vault (spec-v1.md section 5.2).
//
// The file lives in the maintainer's configuration directory, never in the
// working tree, at placet/repos/<owner>/<repo>/vaults (override: the
// PLACET_VAULTS environment variable). Format (version 1), comments start
// with '#':
//
//	format: 1
//
//	[vault release-kdbx]
//	type:       command
//	passphrase: Master password of release.kdbx
//	secret android-keystore: pwdmgr get --database ~/Secrets/release.kdbx --entry "Android keystore" --attachment release.jks
//
// "type" is required and must be "command". "passphrase" is optional: its
// value is the prompt placet shows, once per run, before it writes the
// answer and a newline to the standard input of each command of the vault.
// Without it the command inherits the terminal.
//
// A command line is split like a POSIX shell would (quotes, backslash
// escapes) but runs without a shell; only a leading '~' of a word is
// expanded. On Windows the backslash is an ordinary character, so paths such
// as C:\Secrets\release.kdbx need no doubling; quotes still group words
// (single quotes also protect a double quote character, which cannot
// otherwise appear in a word there).
package localvault

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/gesellix/placet/internal/github"
	"github.com/gesellix/placet/internal/vault"
)

// EnvPath overrides the location of the local vaults file.
const EnvPath = "PLACET_VAULTS"

// FormatVersion is the format this version reads and documents.
const FormatVersion = 1

// TypeCommand is the one vault type so far.
const TypeCommand = "command"

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Secret is one entry of a local vault.
type Secret struct {
	Name    string
	Command string // the command line, as written
	Args    []string
	// tilde marks the words whose leading '~' is expanded.
	tilde []bool
}

// Vault is one [vault <name>] block.
type Vault struct {
	Name string
	Type string
	// Passphrase is the prompt for the vault's passphrase; empty means the
	// commands do not get one on standard input.
	Passphrase string
	Secrets    []*Secret
}

// Secret returns the entry of that name.
func (v *Vault) Secret(name string) *Secret {
	for _, s := range v.Secrets {
		if s.Name == name {
			return s
		}
	}
	return nil
}

// Set is the parsed file.
type Set struct {
	vaults []*Vault
}

// Vaults returns the vaults in file order.
func (s *Set) Vaults() []*Vault {
	if s == nil {
		return nil
	}
	return append([]*Vault(nil), s.vaults...)
}

// Entry is a secret together with the vault it comes from.
type Entry struct {
	Vault  *Vault
	Secret *Secret
}

// Find returns every local vault entry of that name. More than one is a
// conflict the caller refuses.
func (s *Set) Find(name string) []Entry {
	var out []Entry
	if s == nil {
		return nil
	}
	for _, v := range s.vaults {
		if sec := v.Secret(name); sec != nil {
			out = append(out, Entry{v, sec})
		}
	}
	return out
}

// Names returns the distinct secret names of all vaults, sorted.
func (s *Set) Names() []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s.Vaults() {
		for _, sec := range v.Secrets {
			if !seen[sec.Name] {
				seen[sec.Name] = true
				out = append(out, sec.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// PathFor returns where the local vaults file of a repository lives:
// PLACET_VAULTS, or <user config dir>/placet/repos/<owner>/<repo>/vaults.
func PathFor(repo github.Repo) (string, error) {
	if p := os.Getenv(EnvPath); p != "" {
		return p, nil
	}
	for _, part := range []string{repo.Owner, repo.Name} {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `/\`) {
			return "", fmt.Errorf("unusable repository name %q", repo)
		}
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find the configuration directory (set %s): %w", EnvPath, err)
	}
	// GitHub names are case-insensitive.
	return filepath.Join(dir, "placet", "repos", strings.ToLower(repo.Owner), strings.ToLower(repo.Name), "vaults"), nil
}

// HasUserVaults reports whether this user has local vaults of any
// repository: the PLACET_VAULTS file exists, or the directory
// <user config dir>/placet/repos does.
func HasUserVaults() bool {
	if p := os.Getenv(EnvPath); p != "" {
		_, err := os.Stat(p)
		return err == nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return false
	}
	fi, err := os.Stat(filepath.Join(dir, "placet", "repos"))
	return err == nil && fi.IsDir()
}

// Load reads the file at path. A missing file is os.ErrNotExist.
func Load(path string) (*Set, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	s, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Parse reads a local vaults file.
func Parse(r io.Reader) (*Set, error) {
	s := &Set{}
	var cur *Vault
	version := 0
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if version == 0 {
			v, err := parseFormat(line)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			version = v
			continue
		}
		if strings.HasPrefix(line, "[") {
			if cur != nil {
				if err := cur.validate(); err != nil {
					return nil, err
				}
			}
			v, err := s.startVault(line)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			cur = v
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("line %d: settings must follow a [vault <name>] line", n)
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\"", n)
		}
		if err := cur.set(strings.TrimSpace(key), strings.TrimSpace(value)); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if version == 0 {
		return nil, errors.New("not a local vaults file: no format line")
	}
	if cur == nil {
		return nil, errors.New("the local vaults file has no vaults")
	}
	return s, cur.validate()
}

func parseFormat(line string) (int, error) {
	key, value, ok := strings.Cut(line, ":")
	if !ok || strings.TrimSpace(key) != "format" {
		return 0, fmt.Errorf("expected \"format: %d\" first", FormatVersion)
	}
	value = strings.TrimSpace(value)
	v, err := strconv.Atoi(value)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("invalid format version %q", value)
	}
	if v > FormatVersion {
		return 0, fmt.Errorf("format %d is newer than this placet supports (%d), update placet", v, FormatVersion)
	}
	return v, nil
}

func (s *Set) startVault(line string) (*Vault, error) {
	if !strings.HasSuffix(line, "]") {
		return nil, fmt.Errorf("malformed vault line %q", line)
	}
	kind, name, _ := strings.Cut(strings.TrimSpace(line[1:len(line)-1]), " ")
	name = strings.TrimSpace(name)
	if kind != "vault" || name == "" {
		return nil, fmt.Errorf("expected \"[vault <name>]\", got %q", line)
	}
	if !namePattern.MatchString(name) {
		return nil, fmt.Errorf("invalid vault name %q: lowercase letters, digits, '_' and '-'", name)
	}
	for _, v := range s.vaults {
		if v.Name == name {
			return nil, fmt.Errorf("vault %q defined twice", name)
		}
	}
	v := &Vault{Name: name}
	s.vaults = append(s.vaults, v)
	return v, nil
}

func (v *Vault) set(key, value string) error {
	kind, name, isSecret := strings.Cut(key, " ")
	if isSecret && kind == "secret" {
		name = strings.TrimSpace(name)
		if err := vault.ValidateName(name); err != nil {
			return err
		}
		if v.Secret(name) != nil {
			return fmt.Errorf("secret %q defined twice in [vault %s]", name, v.Name)
		}
		if value == "" {
			return fmt.Errorf("secret %s needs a command", name)
		}
		args, tilde, err := splitCommand(value, runtime.GOOS != "windows")
		if err != nil {
			return fmt.Errorf("secret %s: %w", name, err)
		}
		if len(args) == 0 {
			return fmt.Errorf("secret %s needs a command", name)
		}
		v.Secrets = append(v.Secrets, &Secret{Name: name, Command: value, Args: args, tilde: tilde})
		return nil
	}
	switch key {
	case "type":
		if v.Type != "" {
			return fmt.Errorf("type set twice in [vault %s]", v.Name)
		}
		if value != TypeCommand {
			return fmt.Errorf("unknown vault type %q (only %q)", value, TypeCommand)
		}
		v.Type = value
	case "passphrase":
		if v.Passphrase != "" {
			return fmt.Errorf("passphrase set twice in [vault %s]", v.Name)
		}
		if value == "" {
			return errors.New("passphrase needs a prompt text")
		}
		v.Passphrase = value
	default:
		return fmt.Errorf("unknown setting %q", key)
	}
	return nil
}

func (v *Vault) validate() error {
	if v.Type == "" {
		return fmt.Errorf("[vault %s]: type is missing", v.Name)
	}
	if len(v.Secrets) == 0 {
		return fmt.Errorf("[vault %s]: no secrets", v.Name)
	}
	return nil
}

// splitCommand splits a command line into words like a POSIX shell would
// for quotes and backslashes, without any expansion. tilde[i] reports
// whether word i starts with an unquoted '~'. With posix false (Windows),
// the backslash is a literal character everywhere, also inside double
// quotes; quotes still group.
func splitCommand(line string, posix bool) (words []string, tilde []bool, err error) {
	var (
		cur     strings.Builder
		inWord  bool
		tildeOK bool
	)
	flush := func() {
		if inWord {
			words = append(words, cur.String())
			tilde = append(tilde, tildeOK)
			cur.Reset()
			inWord, tildeOK = false, false
		}
	}
	rs := []rune(line)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch c {
		case ' ', '\t':
			flush()
		case '\\':
			if !posix {
				cur.WriteRune(c)
				inWord = true
				continue
			}
			if i+1 >= len(rs) {
				return nil, nil, errors.New("command ends with a backslash")
			}
			i++
			cur.WriteRune(rs[i])
			inWord = true
		case '\'', '"':
			end, err := quoted(&cur, rs, i, posix)
			if err != nil {
				return nil, nil, err
			}
			inWord = true
			i = end
		default:
			if !inWord && c == '~' {
				tildeOK = true
			}
			cur.WriteRune(c)
			inWord = true
		}
	}
	flush()
	return words, tilde, nil
}

// quoted copies the quoted text that starts at rs[i] (a quote character) to
// cur and returns the index of the closing quote. Single quotes are
// literal; in double quotes a backslash escapes only '"' and '\' (not when
// posix is false).
func quoted(cur *strings.Builder, rs []rune, i int, posix bool) (int, error) {
	q := rs[i]
	for j := i + 1; j < len(rs); j++ {
		switch {
		case rs[j] == q:
			return j, nil
		case posix && q == '"' && rs[j] == '\\' && j+1 < len(rs) && (rs[j+1] == '"' || rs[j+1] == '\\'):
			j++
			cur.WriteRune(rs[j])
		default:
			cur.WriteRune(rs[j])
		}
	}
	if q == '"' {
		return 0, errors.New("unterminated double quote")
	}
	return 0, errors.New("unterminated single quote")
}
