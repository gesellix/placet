// Package vault stores named secrets in a directory, each encrypted with age
// to the post-quantum recipients of all maintainers.
//
// Each secret is one file, <dir>/<name>.age, so adding or removing a secret
// changes one file. The plaintext inside carries a header with the format
// version and the secret's name; a file renamed to another secret's name is
// rejected.
package vault

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/fsutil"
)

// FormatVersion is the format this version writes. Reading accepts every
// version up to it.
const FormatVersion = 1

const (
	ext   = ".age"
	magic = "release-it-secret"
)

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidateName checks that name can be used as a secret name: lowercase
// letters, digits, '.', '_' and '-', starting with a letter or digit, at most
// 64 characters.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) || strings.HasSuffix(name, ext) {
		return fmt.Errorf("invalid secret name %q: use lowercase letters, digits, '.', '_' and '-' (at most 64)", name)
	}
	return nil
}

// Vault is a directory of encrypted secrets.
type Vault struct {
	Dir string
}

// New returns the vault at dir. The directory is created on the first Put.
func New(dir string) *Vault {
	return &Vault{Dir: dir}
}

func (v *Vault) path(name string) string {
	return filepath.Join(v.Dir, name+ext)
}

// List returns the names of all secrets, sorted. A missing directory is an
// empty vault.
func (v *Vault) List() ([]string, error) {
	entries, err := os.ReadDir(v.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ext) {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ext)
		if ValidateName(name) != nil {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// Has reports whether a secret exists.
func (v *Vault) Has(name string) (bool, error) {
	if err := ValidateName(name); err != nil {
		return false, err
	}
	_, err := os.Stat(v.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Put encrypts value to recipients and stores it as name, replacing an
// existing secret of that name.
func (v *Vault) Put(name string, value []byte, recipients []age.Recipient) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if len(recipients) == 0 {
		return errors.New("no recipients to encrypt to")
	}
	var plain bytes.Buffer
	fmt.Fprintf(&plain, "%s %d\nname: %s\n\n", magic, FormatVersion, name)
	plain.Write(value)

	var enc bytes.Buffer
	w, err := age.Encrypt(&enc, recipients...)
	if err != nil {
		return err
	}
	if _, err := w.Write(plain.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	if err := os.MkdirAll(v.Dir, 0o755); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(v.path(name), enc.Bytes(), 0o644)
}

// Get decrypts the secret name with identity.
func (v *Vault) Get(name string, identity age.Identity) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	f, err := os.Open(v.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no secret %q in the vault", name)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	r, err := age.Decrypt(f, identity)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, fmt.Errorf("secret %q is not encrypted to your key (ask a maintainer to run release-it vault rekey): %w", name, err)
		}
		return nil, fmt.Errorf("decrypt secret %q: %w", name, err)
	}
	return parse(name, r)
}

func parse(name string, r io.Reader) ([]byte, error) {
	br := bufio.NewReader(r)
	header, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("secret %q: missing header", name)
	}
	fields := strings.Fields(header)
	if len(fields) != 2 || fields[0] != magic {
		return nil, fmt.Errorf("secret %q: not a release-it secret", name)
	}
	version, err := strconv.Atoi(fields[1])
	if err != nil || version < 1 {
		return nil, fmt.Errorf("secret %q: invalid format version %q", name, fields[1])
	}
	if version > FormatVersion {
		return nil, fmt.Errorf("secret %q: format %d is newer than this release-it supports (%d), update release-it", name, version, FormatVersion)
	}
	nameLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("secret %q: missing name", name)
	}
	stored := strings.TrimSpace(strings.TrimPrefix(nameLine, "name:"))
	if !strings.HasPrefix(nameLine, "name:") || stored != name {
		return nil, fmt.Errorf("secret %q: the file holds secret %q (renamed file?)", name, stored)
	}
	blank, err := br.ReadString('\n')
	if err != nil || blank != "\n" {
		return nil, fmt.Errorf("secret %q: malformed header", name)
	}
	return io.ReadAll(br)
}

// Remove deletes the secret name.
func (v *Vault) Remove(name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	err := os.Remove(v.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("no secret %q in the vault", name)
	}
	return err
}

// Rekey decrypts every secret with identity and encrypts it again to
// recipients, in the current format. It decrypts all secrets before writing
// any, so a secret the identity cannot read leaves the vault unchanged.
func (v *Vault) Rekey(identity age.Identity, recipients []age.Recipient) ([]string, error) {
	names, err := v.List()
	if err != nil {
		return nil, err
	}
	values := make(map[string][]byte, len(names))
	for _, name := range names {
		value, err := v.Get(name, identity)
		if err != nil {
			return nil, err
		}
		values[name] = value
	}
	for _, name := range names {
		if err := v.Put(name, values[name], recipients); err != nil {
			return nil, fmt.Errorf("rekey %q (secrets before it are rekeyed already, run rekey again): %w", name, err)
		}
	}
	return names, nil
}
