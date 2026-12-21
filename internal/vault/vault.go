// Package vault stores named secrets in a directory, each encrypted with age
// to the post-quantum recipients of all maintainers.
//
// Each secret is one file, <dir>/<name>.age, so adding or removing a secret
// changes one file. The plaintext inside carries a header with the format
// version and the secret's name; a file renamed to another secret's name is
// rejected.
//
// Format 2 adds the login of the maintainer who wrote the entry and their
// signature over header and value, inside the encryption. Format 3 adds the
// GitHub repository (owner/name) the entry was written for:
//
//	placet-secret 3
//	name: <name>
//	repository: <owner>/<name>
//	signer: <login>
//	signature: <base64url>
//
//	<value>
//
// The signature covers the same text without the signature line. Anyone who
// can write to the repository can encrypt to the maintainers' public keys;
// only a maintainer can sign. The repository in the signature keeps an
// entry from being copied into another repository that shares a
// maintainer: there it is bound to the wrong repository and refused.
//
// Get refuses format 1 entries (unsigned) and format 2 entries (not bound
// to a repository). Rekey rewrites them in the current format once a
// maintainer vouches for them.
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
	"sort"
	"strconv"
	"strings"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/fsutil"
	"github.com/gesellix/placet/internal/secret"
	"github.com/gesellix/placet/internal/signing"
)

// FormatVersion is the format this version writes. Reading accepts every
// version up to it.
const FormatVersion = 3

const (
	ext   = ".age"
	magic = "placet-secret"

	// signContext separates vault signatures from other placet
	// signatures.
	signContext = "placet vault entry"
)

// ErrUnsigned marks a format 1 entry, which carries no signature.
var ErrUnsigned = errors.New("the secret is unsigned (format 1): a maintainer must vouch for it with placet vault rekey")

// ErrUnbound marks a format 2 entry, which is signed but not bound to a
// repository: it may have been copied from another repository.
var ErrUnbound = errors.New("the secret is not bound to a repository (format 2): a maintainer must vouch for it with placet vault rekey")

// ErrOtherRepository marks an entry bound to another repository: copied from
// there, or written before the repository was renamed or transferred.
var ErrOtherRepository = errors.New("the secret is bound to another repository")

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
	Signer string
	// Repo is the repository the entry is bound to (owner/name); empty
	// before format 3.
	Repo    string
	Version int

	signature []byte
	signed    []byte
}

// ValidateName checks a secret name; see secret.ValidateName.
func ValidateName(name string) error { return secret.ValidateName(name) }

// Vault is a directory of encrypted secrets.
type Vault struct {
	Dir string
	// Repo is the GitHub repository (owner/name) the vault belongs to. Put
	// binds new entries to it, Get and Rekey check entries against it. List,
	// Has and Remove do not need it.
	Repo string
}

// New returns the vault at dir that belongs to repo (owner/name, may be
// empty for List, Has and Remove). The directory is created on the first
// Put.
func New(dir, repo string) *Vault {
	return &Vault{Dir: dir, Repo: repo}
}

// checkRepo checks that the vault knows its repository.
func (v *Vault) checkRepo() error {
	owner, name, ok := strings.Cut(v.Repo, "/")
	if !ok || owner == "" || name == "" || strings.ContainsAny(v.Repo, " \n") || strings.Count(v.Repo, "/") != 1 {
		return fmt.Errorf("the vault needs its GitHub repository as owner/name, not %q", v.Repo)
	}
	return nil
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

// signedText is what a signature covers: the header without the signature
// line, and the value. Format 2 has no repository line.
func signedText(version int, name, repo, signer string, value []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %d\nname: %s\n", magic, version, name)
	if version >= 3 {
		fmt.Fprintf(&b, "repository: %s\n", repo)
	}
	fmt.Fprintf(&b, "signer: %s\n\n", signer)
	b.Write(value)
	return b.Bytes()
}

// Put signs value for the vault's repository, encrypts it to recipients and
// stores it as name, replacing an existing secret of that name.
func (v *Vault) Put(name string, value []byte, recipients []age.Recipient, signer Signer) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if err := v.checkRepo(); err != nil {
		return err
	}
	if len(recipients) == 0 {
		return errors.New("no recipients to encrypt to")
	}
	if signer.Key == nil || signer.Login == "" || strings.ContainsAny(signer.Login, " \n") {
		return errors.New("writing a secret needs a signing key")
	}
	sig, err := signer.Key.Sign(signContext, signedText(FormatVersion, name, v.Repo, signer.Login, value))
	if err != nil {
		return err
	}
	var plain bytes.Buffer
	fmt.Fprintf(&plain, "%s %d\nname: %s\nrepository: %s\nsigner: %s\nsignature: %s\n\n",
		magic, FormatVersion, name, v.Repo, signer.Login, base64.RawURLEncoding.EncodeToString(sig))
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
// it for the vault's repository. It refuses format 1 entries (ErrUnsigned),
// format 2 entries (ErrUnbound) and entries bound to another repository
// (ErrOtherRepository).
func (v *Vault) Get(name string, identity age.Identity, verifier Verifier) (*Entry, error) {
	if err := v.checkRepo(); err != nil {
		return nil, err
	}
	e, err := v.open(name, identity)
	if err != nil {
		return nil, err
	}
	if err := e.verifySignature(name, verifier); err != nil {
		return nil, err
	}
	if err := v.checkBinding(name, e); err != nil {
		clear(e.Value)
		return nil, err
	}
	return e, nil
}

// verifySignature checks that a current maintainer signed the entry. It
// refuses format 1 entries (ErrUnsigned).
func (e *Entry) verifySignature(name string, verifier Verifier) error {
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

// checkBinding checks that a signed entry is bound to the vault's
// repository. GitHub compares owner and name without case, so does this.
func (v *Vault) checkBinding(name string, e *Entry) error {
	if e.Version < 3 {
		return fmt.Errorf("secret %q: %w", name, ErrUnbound)
	}
	if !strings.EqualFold(e.Repo, v.Repo) {
		return fmt.Errorf("secret %q: %w: %s, not %s (copied from there? after a rename or transfer, run placet vault rekey)", name, ErrOtherRepository, e.Repo, v.Repo)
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
			return nil, fmt.Errorf("secret %q is not encrypted to your key (ask a maintainer to run placet vault rekey): %w", name, err)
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
		return nil, fmt.Errorf("secret %q: not a placet secret", name)
	}
	version, err := strconv.Atoi(fields[1])
	if err != nil || version < 1 {
		return nil, fmt.Errorf("secret %q: invalid format version %q", name, fields[1])
	}
	if version > FormatVersion {
		return nil, fmt.Errorf("secret %q: format %d is newer than this placet supports (%d), update placet", name, version, FormatVersion)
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
	if err := e.parseSigned(name, field); err != nil {
		return nil, err
	}
	blank, err := br.ReadString('\n')
	if err != nil || blank != "\n" {
		return nil, fmt.Errorf("secret %q: malformed header", name)
	}
	if e.Value, err = io.ReadAll(br); err != nil {
		return nil, err
	}
	if version >= 2 {
		e.signed = signedText(version, name, e.Repo, e.Signer, e.Value)
	}
	return e, nil
}

// parseSigned reads the header lines that format 2 and later add:
// repository (format 3), signer and signature.
func (e *Entry) parseSigned(name string, field func(key string) (string, error)) error {
	var err error
	if e.Version >= 3 {
		if e.Repo, err = field("repository"); err != nil {
			return err
		}
	}
	if e.Version < 2 {
		return nil
	}
	if e.Signer, err = field("signer"); err != nil {
		return err
	}
	sig, err := field("signature")
	if err != nil {
		return err
	}
	if e.signature, err = base64.RawURLEncoding.DecodeString(sig); err != nil {
		return fmt.Errorf("secret %q: signature: %w", name, err)
	}
	return nil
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
	// Vouch is asked once with the entries that are not signed for the
	// vault's repository by a maintainer: unsigned (format 1), not bound to
	// a repository (format 2), or bound to another repository. The rekey
	// goes on only if it returns true. Nil refuses such entries.
	Vouch func(unverified []Unverified) (bool, error)
}

// Unverified is an entry that Rekey signs only after a maintainer vouches
// for it.
type Unverified struct {
	Name string
	// Signer is the maintainer who signed the entry; empty if unsigned
	// (format 1).
	Signer string
	// Repo is the repository the entry is bound to; empty before format 3.
	Repo string
}

// Rekey decrypts every secret with identity, checks its signature and
// repository, and writes it again encrypted to recipients, signed for the
// vault's repository, in the current format. It reads and checks all
// secrets before writing any, so a secret the identity cannot read or
// verify leaves the vault unchanged.
func (v *Vault) Rekey(identity age.Identity, recipients []age.Recipient, opts RekeyOptions) ([]string, error) {
	if err := v.checkRepo(); err != nil {
		return nil, err
	}
	names, err := v.List()
	if err != nil {
		return nil, err
	}
	values := make(map[string][]byte, len(names))
	defer func() {
		for _, value := range values {
			clear(value)
		}
	}()
	var unverified []Unverified
	for _, name := range names {
		e, err := v.open(name, identity)
		if err != nil {
			return nil, err
		}
		values[name] = e.Value
		if err := e.verifySignature(name, opts.Verifier); err != nil {
			if !errors.Is(err, ErrUnsigned) {
				return nil, err
			}
			unverified = append(unverified, Unverified{Name: name})
			continue
		}
		if err := v.checkBinding(name, e); err != nil {
			unverified = append(unverified, Unverified{Name: name, Signer: e.Signer, Repo: e.Repo})
		}
	}
	if len(unverified) > 0 {
		if opts.Vouch == nil {
			var n []string
			for _, u := range unverified {
				n = append(n, u.Name)
			}
			return nil, fmt.Errorf("secrets not signed for %s: %s (a maintainer must vouch for them with placet vault rekey)", v.Repo, strings.Join(n, ", "))
		}
		ok, err := opts.Vouch(unverified)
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
