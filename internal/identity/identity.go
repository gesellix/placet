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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/gesellix/release-it/internal/fsutil"
)

const (
	// EnvPath overrides the default location of the identity file.
	EnvPath = "RELEASE_IT_IDENTITY"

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

// DefaultPaths returns the paths from RELEASE_IT_IDENTITY, or the user's
// configuration directory (for example ~/.config/release-it on Linux,
// ~/Library/Application Support/release-it on macOS).
func DefaultPaths() (Paths, error) {
	if p := os.Getenv(EnvPath); p != "" {
		return PathsFor(p), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("find the configuration directory (set %s): %w", EnvPath, err)
	}
	return PathsFor(filepath.Join(dir, "release-it", identityFile)), nil
}

// PathsFor returns the paths for an identity file at path. The recipient file
// sits next to it, with the extension replaced by .pub.
func PathsFor(path string) Paths {
	base := strings.TrimSuffix(path, filepath.Ext(path))
	return Paths{Identity: path, Recipient: base + ".pub"}
}

// Generate creates a new hybrid post-quantum identity, writes it encrypted
// with passphrase, and writes its recipient. It never overwrites an existing
// identity.
func Generate(p Paths, passphrase string) (*age.HybridIdentity, error) {
	if len(passphrase) < MinPassphraseLen {
		return nil, fmt.Errorf("the passphrase must have at least %d characters", MinPassphraseLen)
	}
	for _, f := range []string{p.Identity, p.Recipient} {
		if _, err := os.Stat(f); err == nil {
			return nil, fmt.Errorf("%w: %s", ErrExists, f)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	recipient := id.Recipient().String()

	var plain bytes.Buffer
	fmt.Fprintf(&plain, "# created: %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&plain, "# public key: %s\n", recipient)
	fmt.Fprintf(&plain, "%s\n", id.String())

	sr, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, err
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

	if err := os.MkdirAll(filepath.Dir(p.Identity), 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileExclusive(p.Identity, enc.Bytes(), 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileExclusive(p.Recipient, []byte(recipient+"\n"), 0o644); err != nil {
		_ = os.Remove(p.Identity)
		return nil, err
	}
	return id, nil
}

// Load decrypts the identity file with passphrase.
func Load(p Paths, passphrase string) (*age.HybridIdentity, error) {
	f, err := os.Open(p.Identity)
	if err != nil {
		return nil, fmt.Errorf("open the identity (create one with release-it keygen): %w", err)
	}
	defer func() { _ = f.Close() }()

	si, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(f, si)
	if err != nil {
		return nil, fmt.Errorf("decrypt the identity %s (wrong passphrase?): %w", p.Identity, err)
	}
	return parseIdentity(r)
}

func parseIdentity(r io.Reader) (*age.HybridIdentity, error) {
	sc := bufio.NewScanner(r)
	var found *age.HybridIdentity
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if found != nil {
			return nil, errors.New("the identity file holds more than one key")
		}
		id, err := age.ParseHybridIdentity(line)
		if err != nil {
			return nil, fmt.Errorf("the identity file holds no post-quantum age key: %w", err)
		}
		found = id
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, errors.New("the identity file holds no key")
	}
	return found, nil
}

// LoadRecipient reads the public recipient, which needs no passphrase.
func LoadRecipient(p Paths) (*age.HybridRecipient, error) {
	b, err := os.ReadFile(p.Recipient)
	if err != nil {
		return nil, fmt.Errorf("read the public key (create one with release-it keygen): %w", err)
	}
	r, err := age.ParseHybridRecipient(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Recipient, err)
	}
	return r, nil
}
