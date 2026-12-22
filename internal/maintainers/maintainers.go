// Package maintainers reads and writes the list of maintainers and their
// public keys (.placet/maintainers).
//
// Format (version 2), one entry per line, comments start with '#':
//
//	format 2
//	<github-login> <age1pq1... recipient> [<placet-sig1:... signing key>]
//
// The signing key is optional, so a maintainer who has not upgraded their
// identity yet keeps their entry; such a maintainer cannot sign vault
// entries. Version 1 entries have no signing key.
package maintainers

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"filippo.io/age"

	"github.com/gesellix/placet/internal/fsutil"
	"github.com/gesellix/placet/internal/signing"
)

// FormatVersion is the format this version writes. Reading accepts every
// version up to it.
const FormatVersion = 2

// GitHub logins: alphanumeric and single hyphens, not at the start or end,
// at most 39 characters.
var loginPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9]|-[A-Za-z0-9]){0,38}$`)

// Maintainer is one entry of the list.
type Maintainer struct {
	Login     string
	Recipient *age.HybridRecipient
	// Signing is nil while the maintainer has no signing key.
	Signing *signing.PublicKey
}

// List is the parsed maintainers file.
type List struct {
	entries []Maintainer
}

// Entries returns the maintainers, sorted by login.
func (l *List) Entries() []Maintainer {
	out := make([]Maintainer, len(l.entries))
	copy(out, l.entries)
	return out
}

// Recipients returns every maintainer's recipient, to encrypt to.
func (l *List) Recipients() []age.Recipient {
	out := make([]age.Recipient, 0, len(l.entries))
	for _, m := range l.entries {
		out = append(out, m.Recipient)
	}
	return out
}

// Find returns the maintainer with login, compared case-insensitively as
// GitHub does.
func (l *List) Find(login string) (Maintainer, bool) {
	for _, m := range l.entries {
		if strings.EqualFold(m.Login, login) {
			return m, true
		}
	}
	return Maintainer{}, false
}

// FindByRecipient returns the maintainer with this age recipient.
func (l *List) FindByRecipient(r *age.HybridRecipient) (Maintainer, bool) {
	for _, m := range l.entries {
		if m.Recipient.String() == r.String() {
			return m, true
		}
	}
	return Maintainer{}, false
}

// SigningKey returns the signing key of a maintainer, for verifying what
// they signed. ok is false for unknown logins and for maintainers without a
// signing key.
func (l *List) SigningKey(login string) (*signing.PublicKey, bool) {
	m, found := l.Find(login)
	if !found || m.Signing == nil {
		return nil, false
	}
	return m.Signing, true
}

// Add adds a maintainer. Logins and keys must be unique.
func (l *List) Add(m Maintainer) error {
	if !loginPattern.MatchString(m.Login) {
		return fmt.Errorf("%q is not a valid GitHub login", m.Login)
	}
	if m.Recipient == nil {
		return fmt.Errorf("%s needs an age key", m.Login)
	}
	if _, ok := l.Find(m.Login); ok {
		return fmt.Errorf("%s is already a maintainer", m.Login)
	}
	if err := l.keysFree(m, ""); err != nil {
		return err
	}
	l.entries = append(l.entries, m)
	l.sort()
	return nil
}

// Replace changes the keys of an existing maintainer.
func (l *List) Replace(m Maintainer) error {
	for i, e := range l.entries {
		if strings.EqualFold(e.Login, m.Login) {
			if m.Recipient == nil {
				return fmt.Errorf("%s needs an age key", m.Login)
			}
			if err := l.keysFree(m, e.Login); err != nil {
				return err
			}
			m.Login = e.Login
			l.entries[i] = m
			return nil
		}
	}
	return fmt.Errorf("%s is not a maintainer", m.Login)
}

// keysFree checks that nobody but except holds m's keys.
func (l *List) keysFree(m Maintainer, except string) error {
	for _, e := range l.entries {
		if strings.EqualFold(e.Login, except) {
			continue
		}
		if e.Recipient.String() == m.Recipient.String() {
			return fmt.Errorf("this age key already belongs to %s", e.Login)
		}
		if m.Signing != nil && m.Signing.Equal(e.Signing) {
			return fmt.Errorf("this signing key already belongs to %s", e.Login)
		}
	}
	return nil
}

// Remove removes a maintainer. The last maintainer cannot be removed, since
// nobody could decrypt the vault afterwards.
func (l *List) Remove(login string) error {
	for i, m := range l.entries {
		if strings.EqualFold(m.Login, login) {
			if len(l.entries) == 1 {
				return errors.New("cannot remove the last maintainer")
			}
			l.entries = append(l.entries[:i], l.entries[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%s is not a maintainer", login)
}

func (l *List) sort() {
	sort.Slice(l.entries, func(i, j int) bool {
		return strings.ToLower(l.entries[i].Login) < strings.ToLower(l.entries[j].Login)
	})
}

// Parse reads a maintainers file.
func Parse(r io.Reader) (*List, error) {
	sc := bufio.NewScanner(r)
	l := &List{}
	version := 0
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if version == 0 {
			if len(fields) != 2 || fields[0] != "format" {
				return nil, fmt.Errorf("line %d: expected \"format %d\" before the first entry", n, FormatVersion)
			}
			v, err := strconv.Atoi(fields[1])
			if err != nil || v < 1 {
				return nil, fmt.Errorf("line %d: invalid format version %q", n, fields[1])
			}
			if v > FormatVersion {
				return nil, fmt.Errorf("line %d: format %d is newer than this placet supports (%d), update placet", n, v, FormatVersion)
			}
			version = v
			continue
		}
		m, err := parseEntry(fields, version)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if err := l.Add(m); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if version == 0 {
		return nil, errors.New("not a maintainers file: no format line")
	}
	if len(l.entries) == 0 {
		return nil, errors.New("the maintainers file lists nobody")
	}
	return l, nil
}

// parseEntry reads one entry line of a file in the given format version.
func parseEntry(fields []string, version int) (Maintainer, error) {
	maxFields := 2
	if version >= 2 {
		maxFields = 3
	}
	if len(fields) < 2 || len(fields) > maxFields {
		if version >= 2 {
			return Maintainer{}, errors.New(`expected "<login> <age key> [<signing key>]"`)
		}
		return Maintainer{}, errors.New(`expected "<login> <recipient>"`)
	}
	m := Maintainer{Login: fields[0]}
	rcpt, err := age.ParseHybridRecipient(fields[1])
	if err != nil {
		return Maintainer{}, fmt.Errorf("%s needs a post-quantum age key (age1pq1...): %w", fields[0], err)
	}
	m.Recipient = rcpt
	if len(fields) == 3 {
		if m.Signing, err = signing.ParsePublicKey(fields[2]); err != nil {
			return Maintainer{}, fmt.Errorf("%s: %w", fields[0], err)
		}
	}
	return m, nil
}

// Load reads the maintainers file at path.
func Load(path string) (*List, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	l, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// Marshal renders the list in the current format. Pinned receive actions of
// earlier releases read this file: once there is a format 3, write it only
// for a list that format 2 cannot express.
func (l *List) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString("# placet maintainers: GitHub login, post-quantum age public key,\n")
	b.WriteString("# and signing key. Change this file only through a reviewed pull request.\n")
	fmt.Fprintf(&b, "format %d\n", FormatVersion)
	for _, m := range l.entries {
		if m.Signing != nil {
			fmt.Fprintf(&b, "%s %s %s\n", m.Login, m.Recipient, m.Signing)
		} else {
			fmt.Fprintf(&b, "%s %s\n", m.Login, m.Recipient)
		}
	}
	return b.Bytes()
}

// Save writes the list to path.
func (l *List) Save(path string) error {
	return fsutil.WriteFileAtomic(path, l.Marshal(), 0o644)
}

// MayRelease reports whether a GitHub repository role counts as a
// maintainer role: admin or maintain (placet maintainers check).
func MayRelease(role string) bool {
	return role == "admin" || role == "maintain"
}
