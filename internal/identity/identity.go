// Package identity manages a maintainer's post-quantum age identity.
//
// The identity is stored encrypted with a passphrase (age scrypt), next to a
// plaintext copy of its public recipient, so that showing the recipient needs
// no passphrase.
package identity

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/fsutil"
	"github.com/gesellix/placet/internal/signing"
)

const (
	// EnvPath overrides the default location of the identity file.
	EnvPath = "PLACET_IDENTITY"

	identityFile  = "identity.age"
	recipientFile = "identity.pub"

	// MinPassphraseLen is the shortest passphrase Generate accepts.
	MinPassphraseLen = 12
)

// ErrExists is returned when an identity already exists at the target path.
var ErrExists = errors.New("an identity already exists")

// Paths locates the identity file and its public recipient file.
type Paths struct {
	Identity  string
	Recipient string
}

// DefaultPaths returns the paths from PLACET_IDENTITY, or the user's
// configuration directory (for example ~/.config/placet on Linux,
// ~/Library/Application Support/placet on macOS).
func DefaultPaths() (Paths, error) {
	if p := os.Getenv(EnvPath); p != "" {
		return PathsFor(p), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("find the configuration directory (set %s): %w", EnvPath, err)
	}
	return PathsFor(filepath.Join(dir, "placet", identityFile)), nil
}

// PathsFor returns the paths for an identity file at path. The recipient file
// sits next to it, with the extension replaced by .pub.
func PathsFor(path string) Paths {
	base := strings.TrimSuffix(path, filepath.Ext(path))
	return Paths{Identity: path, Recipient: base + ".pub"}
}

// FormatVersion is the identity format this version writes. Version 1
// holds only the age key and has no header line; version 2 starts with
// "placet-identity 2" and adds the signing key.
const FormatVersion = 2

const header = "placet-identity"

// Identity is a maintainer's private keys.
type Identity struct {
	Age *age.HybridIdentity
	// Signing is nil for a version 1 identity (see Upgrade).
	Signing *signing.PrivateKey
}

// Public is a maintainer's public keys, as identity.pub stores them.
type Public struct {
	Recipient *age.HybridRecipient
	// Signing is nil for a version 1 identity.
	Signing *signing.PublicKey
}

// Public returns the public keys.
func (id *Identity) Public() *Public {
	p := &Public{Recipient: id.Age.Recipient()}
	if id.Signing != nil {
		p.Signing = id.Signing.Public()
	}
	return p
}

// CheckFree returns ErrExists if an identity or public key file exists at
// the paths.
func (p Paths) CheckFree() error {
	for _, f := range []string{p.Identity, p.Recipient} {
		if _, err := os.Stat(f); err == nil {
			return fmt.Errorf("%w: %s", ErrExists, f)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// ErrWrongPassphrase is returned when the passphrase does not decrypt the
// identity.
var ErrWrongPassphrase = errors.New("wrong passphrase")

// Generate creates a new identity (hybrid post-quantum age key and signing
// key), writes it encrypted with passphrase, and writes its public keys. It
// never overwrites an existing identity.
func Generate(p Paths, passphrase string) (*Identity, error) {
	if len(passphrase) < MinPassphraseLen {
		return nil, fmt.Errorf("the passphrase must have at least %d characters", MinPassphraseLen)
	}
	if err := p.CheckFree(); err != nil {
		return nil, err
	}
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	sk, err := signing.Generate()
	if err != nil {
		return nil, err
	}
	id := &Identity{Age: a, Signing: sk}
	enc, err := encrypt(id, passphrase)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p.Identity), 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileExclusive(p.Identity, enc, 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileExclusive(p.Recipient, id.Public().Marshal(), 0o644); err != nil {
		_ = os.Remove(p.Identity)
		return nil, err
	}
	return id, nil
}

// ErrCurrent is returned by Upgrade for an identity in the current format.
var ErrCurrent = errors.New("the identity is in the current format already")

// Upgrade adds a signing key to a version 1 identity and rewrites both files
// in the current format. The age key stays the same, so the vault needs no
// re-encryption. The old files are kept next to the new ones with the
// suffix ".v1", for the maintainer to delete.
func Upgrade(p Paths, passphrase string) (*Identity, error) {
	id, err := Load(p, passphrase)
	if err != nil {
		return nil, err
	}
	if id.Signing != nil {
		// An upgrade that was interrupted before it wrote the public keys
		// is finished here.
		want := id.Public().Marshal()
		if got, err := os.ReadFile(p.Recipient); err == nil && bytes.Equal(got, want) {
			return nil, ErrCurrent
		}
		if err := fsutil.WriteFileAtomic(p.Recipient, want, 0o644); err != nil {
			return nil, err
		}
		return id, nil
	}
	if id.Signing, err = signing.Generate(); err != nil {
		return nil, err
	}
	enc, err := encrypt(id, passphrase)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		path string
		mode os.FileMode
	}{{p.Identity, 0o600}, {p.Recipient, 0o644}} {
		old, err := os.ReadFile(f.path)
		if err != nil {
			return nil, err
		}
		if kept, err := os.ReadFile(f.path + ".v1"); err == nil && bytes.Equal(kept, old) {
			continue // from an interrupted upgrade
		}
		if err := fsutil.WriteFileExclusive(f.path+".v1", old, f.mode); err != nil {
			return nil, fmt.Errorf("keep a copy of the old identity: %w", err)
		}
	}
	if err := fsutil.WriteFileAtomic(p.Identity, enc, 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileAtomic(p.Recipient, id.Public().Marshal(), 0o644); err != nil {
		return nil, err
	}
	return id, nil
}

// workFactor is the scrypt work factor (log2 of N) for identity files
// written by this process; 0 keeps age's default. Only tests lower it, with
// UseFastKDFForTests.
var workFactor int

// FastWorkFactor is the scrypt work factor that UseFastKDFForTests sets.
const FastWorkFactor = 10

// UseFastKDFForTests makes the identity files written afterwards cheap to
// encrypt and decrypt, so tests that create many identities stay fast,
// especially under the race detector. It panics outside a test binary: a
// placet build always encrypts identities with age's default work factor.
// Call it from TestMain, before any test runs.
func UseFastKDFForTests() {
	// The test binary registers -test.v (testing.Init, before TestMain);
	// checking for it keeps the testing package out of the placet binary.
	if flag.Lookup("test.v") == nil {
		panic("identity: UseFastKDFForTests called outside a test")
	}
	workFactor = FastWorkFactor
}

func encrypt(id *Identity, passphrase string) ([]byte, error) {
	pub := id.Public()
	var plain bytes.Buffer
	fmt.Fprintf(&plain, "%s %d\n", header, FormatVersion)
	fmt.Fprintf(&plain, "# created: %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&plain, "# public key: %s\n", pub.Recipient)
	fmt.Fprintf(&plain, "# signing key: %s\n", pub.Signing)
	fmt.Fprintf(&plain, "%s\n%s\n", id.Age.String(), id.Signing.String())

	sr, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
	}
	if workFactor != 0 {
		sr.SetWorkFactor(workFactor)
	}
	var enc bytes.Buffer
	w, err := age.Encrypt(&enc, sr)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain.Bytes()); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return enc.Bytes(), nil
}

// Load decrypts the identity file with passphrase. It reads every format
// version; a version 1 identity has no signing key.
func Load(p Paths, passphrase string) (*Identity, error) {
	plain, err := Decrypt(p, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return Parse(plain)
}

// Decrypt returns the plain text of the identity file, for a caller that
// keeps it (in locked memory) and parses it when needed. The caller wipes
// it. It is read into one buffer of its final size, so no grown copy is
// left behind.
func Decrypt(p Paths, passphrase string) ([]byte, error) {
	data, err := os.ReadFile(p.Identity)
	if err != nil {
		return nil, fmt.Errorf("open the identity (create one with placet keygen): %w", err)
	}
	si, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(data), si)
	var noMatch *age.NoIdentityMatchError
	if errors.As(err, &noMatch) {
		return nil, fmt.Errorf("decrypt the identity %s: %w", p.Identity, ErrWrongPassphrase)
	}
	if err != nil {
		return nil, fmt.Errorf("decrypt the identity %s: %w", p.Identity, err)
	}
	// The plain text is shorter than the encrypted file.
	plain := make([]byte, 0, len(data))
	for {
		if len(plain) == cap(plain) {
			clear(plain)
			return nil, fmt.Errorf("decrypt the identity %s: longer than the file", p.Identity)
		}
		n, err := r.Read(plain[len(plain):cap(plain)])
		plain = plain[:len(plain)+n]
		if err == io.EOF {
			return plain, nil
		}
		if err != nil {
			clear(plain[:cap(plain)])
			return nil, fmt.Errorf("decrypt the identity %s: %w", p.Identity, err)
		}
	}
}

// Parse reads the plain text of an identity file (see Decrypt). The parsed
// keys are ordinary Go values, which cannot be wiped: keep them only while
// they are used.
func Parse(plain []byte) (*Identity, error) {
	return parseIdentity(bytes.NewReader(plain))
}

func parseIdentity(r io.Reader) (*Identity, error) {
	sc := bufio.NewScanner(r)
	id := &Identity{}
	version := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if version == 0 {
			version = 1 // no header line: version 1
			if v, ok := strings.CutPrefix(line, header+" "); ok {
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n < 2 {
					return nil, fmt.Errorf("invalid identity format %q", v)
				}
				if n > FormatVersion {
					return nil, fmt.Errorf("identity format %d is newer than this placet supports (%d), update placet", n, FormatVersion)
				}
				version = n
				continue
			}
		}
		switch {
		case strings.HasPrefix(line, "PLACET-SIG-SECRET-"):
			if version < 2 || id.Signing != nil {
				return nil, errors.New("unexpected signing key in the identity file")
			}
			sk, err := signing.ParsePrivateKey(line)
			if err != nil {
				return nil, err
			}
			id.Signing = sk
		default:
			if id.Age != nil {
				return nil, errors.New("the identity file holds more than one age key")
			}
			a, err := age.ParseHybridIdentity(line)
			if err != nil {
				return nil, fmt.Errorf("the identity file holds no post-quantum age key: %w", err)
			}
			id.Age = a
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if id.Age == nil {
		return nil, errors.New("the identity file holds no key")
	}
	if version >= 2 && id.Signing == nil {
		return nil, errors.New("the identity file has no signing key")
	}
	return id, nil
}

// Marshal renders the public keys as identity.pub stores them: the age
// recipient, then the signing key if there is one.
func (p *Public) Marshal() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s\n", p.Recipient)
	if p.Signing != nil {
		fmt.Fprintf(&b, "%s\n", p.Signing)
	}
	return b.Bytes()
}

// LoadPublic reads the public keys, which needs no passphrase.
func LoadPublic(p Paths) (*Public, error) {
	b, err := os.ReadFile(p.Recipient)
	if err != nil {
		return nil, fmt.Errorf("read the public key (create one with placet keygen): %w", err)
	}
	pub := &Public{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case pub.Recipient == nil:
			if pub.Recipient, err = age.ParseHybridRecipient(line); err != nil {
				return nil, fmt.Errorf("%s: %w", p.Recipient, err)
			}
		case pub.Signing == nil:
			if pub.Signing, err = signing.ParsePublicKey(line); err != nil {
				return nil, fmt.Errorf("%s: %w", p.Recipient, err)
			}
		default:
			return nil, fmt.Errorf("%s: unexpected line", p.Recipient)
		}
	}
	if pub.Recipient == nil {
		return nil, fmt.Errorf("%s holds no public key", p.Recipient)
	}
	return pub, nil
}

// LoadRecipient reads the public age recipient, which needs no passphrase.
func LoadRecipient(p Paths) (*age.HybridRecipient, error) {
	pub, err := LoadPublic(p)
	if err != nil {
		return nil, err
	}
	return pub.Recipient, nil
}
