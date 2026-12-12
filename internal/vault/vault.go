// Package vault stores named secrets in a directory, each encrypted with age
// to the post-quantum recipients of all maintainers.
//
// Each secret is one file, <dir>/<name>.age, so adding or removing a secret
// changes one file. The plaintext inside carries a header with the format
// version and the secret's name; a file renamed to another secret's name is
// rejected.
//
// Format 2 adds the login of the maintainer who wrote the entry and their
// signature over header and value, inside the encryption:
//
//	release-it-secret 2
//	name: <name>
//	signer: <login>
//	signature: <base64url>
//
//	<value>
//
// The signature covers the same text without the signature line. Anyone who
// can write to the repository can encrypt to the maintainers' public keys;
// only a maintainer can sign. Format 1 entries are unsigned: Get refuses
// them, and Rekey rewrites them signed once a maintainer vouches for them.
package vault

import (
	"bufio"
	"bytes"
	"encoding/base64"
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
	"github.com/gesellix/release-it/internal/signing"
)

// FormatVersion is the format this version writes. Reading accepts every
// version up to it.
const FormatVersion = 2

const (
	ext   = ".age"
	magic = "release-it-secret"

	// signContext separates vault signatures from other release-it
	// signatures.
	signContext = "release-it vault entry"
)

// ErrUnsigned marks a format 1 entry, which carries no signature.
var ErrUnsigned = errors.New("the secret is unsigned (format 1): a maintainer must vouch for it with release-it vault rekey")

// Signer signs the entries a maintainer writes.
type Signer struct {
	Login string
	Key   *signing.PrivateKey
}

// Verifier knows the maintainers' signing keys (maintainers.List).
type Verifier interface {
	SigningKey(login string) (*signing.PublicKey, bool)
}

// Entry is a decrypted secret.
type Entry struct {
	Value []byte
	// Signer is the login of the maintainer who wrote the entry; empty for a
	// format 1 entry.
	Signer  string
	Version int

	signature []byte
	signed    []byte
}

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

// signedText is what a format 2 signature covers.
func signedText(name, signer string, value []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s 2\nname: %s\nsigner: %s\n\n", magic, name, signer)
	b.Write(value)
	return b.Bytes()
}

// Put signs value, encrypts it to recipients and stores it as name,
// replacing an existing secret of that name.
func (v *Vault) Put(name string, value []byte, recipients []age.Recipient, signer Signer) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if len(recipients) == 0 {
		return errors.New("no recipients to encrypt to")
	}
	if signer.Key == nil || signer.Login == "" || strings.ContainsAny(signer.Login, " \n") {
		return errors.New("writing a secret needs a signing key")
	}
	sig, err := signer.Key.Sign(signContext, signedText(name, signer.Login, value))
	if err != nil {
		return err
	}
	var plain bytes.Buffer
	fmt.Fprintf(&plain, "%s %d\nname: %s\nsigner: %s\nsignature: %s\n\n",
		magic, FormatVersion, name, signer.Login, base64.RawURLEncoding.EncodeToString(sig))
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

// Get decrypts the secret name and checks that a current maintainer signed
// it. It refuses format 1 entries (ErrUnsigned).
func (v *Vault) Get(name string, identity age.Identity, verifier Verifier) (*Entry, error) {
	e, err := v.open(name, identity)
	if err != nil {
		return nil, err
	}
	if err := e.verify(name, verifier); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Entry) verify(name string, verifier Verifier) error {
	if e.Version < 2 {
		return fmt.Errorf("secret %q: %w", name, ErrUnsigned)
	}
	key, ok := verifier.SigningKey(e.Signer)
	if !ok {
		return fmt.Errorf("secret %q is signed by %s, who is not a maintainer with a signing key", name, e.Signer)
	}
	if err := key.Verify(signContext, e.signed, e.signature); err != nil {
		return fmt.Errorf("secret %q: %w (signer %s)", name, err, e.Signer)
	}
	return nil
}

// open decrypts and parses an entry without checking its signature.
func (v *Vault) open(name string, identity age.Identity) (*Entry, error) {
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

func parse(name string, r io.Reader) (*Entry, error) {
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
	field := func(key string) (string, error) {
		line, err := br.ReadString('\n')
		value, ok := strings.CutPrefix(line, key+": ")
		if err != nil || !ok {
			return "", fmt.Errorf("secret %q: missing %s", name, key)
		}
		return strings.TrimSuffix(value, "\n"), nil
	}
	stored, err := field("name")
	if err != nil {
		return nil, err
	}
	if stored != name {
		return nil, fmt.Errorf("secret %q: the file holds secret %q (renamed file?)", name, stored)
	}
	e := &Entry{Version: version}
	if version >= 2 {
		if e.Signer, err = field("signer"); err != nil {
			return nil, err
		}
		sig, err := field("signature")
		if err != nil {
			return nil, err
		}
		if e.signature, err = base64.RawURLEncoding.DecodeString(sig); err != nil {
			return nil, fmt.Errorf("secret %q: signature: %w", name, err)
		}
	}
	blank, err := br.ReadString('\n')
	if err != nil || blank != "\n" {
		return nil, fmt.Errorf("secret %q: malformed header", name)
	}
	if e.Value, err = io.ReadAll(br); err != nil {
		return nil, err
	}
	if version >= 2 {
		e.signed = signedText(name, e.Signer, e.Value)
	}
	return e, nil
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

// RekeyOptions control Rekey.
type RekeyOptions struct {
	// Verifier checks the existing signatures: the maintainers as they were
	// before a change to the list.
	Verifier Verifier
	// Signer signs the rewritten entries.
	Signer Signer
	// Vouch is asked once with the names of unsigned (format 1) entries; the
	// rekey goes on only if it returns true. Nil refuses unsigned entries.
	Vouch func(unsigned []string) (bool, error)
}

// Rekey decrypts every secret with identity, checks its signature, and
// writes it again encrypted to recipients, signed, in the current format.
// It reads and checks all secrets before writing any, so a secret the
// identity cannot read or verify leaves the vault unchanged.
func (v *Vault) Rekey(identity age.Identity, recipients []age.Recipient, opts RekeyOptions) ([]string, error) {
	names, err := v.List()
	if err != nil {
		return nil, err
	}
	values := make(map[string][]byte, len(names))
	var unsigned []string
	for _, name := range names {
		e, err := v.open(name, identity)
		if err != nil {
			return nil, err
		}
		if err := e.verify(name, opts.Verifier); err != nil {
			if !errors.Is(err, ErrUnsigned) {
				return nil, err
			}
			unsigned = append(unsigned, name)
		}
		values[name] = e.Value
	}
	if len(unsigned) > 0 {
		if opts.Vouch == nil {
			return nil, fmt.Errorf("unsigned secrets: %s: %w", strings.Join(unsigned, ", "), ErrUnsigned)
		}
		ok, err := opts.Vouch(unsigned)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("stopped, the vault is unchanged")
		}
	}
	for _, name := range names {
		if err := v.Put(name, values[name], recipients, opts.Signer); err != nil {
			return nil, fmt.Errorf("rekey %q (secrets before it are rekeyed already, run rekey again): %w", name, err)
		}
	}
	return names, nil
}
