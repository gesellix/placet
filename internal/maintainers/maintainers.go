// Package maintainers reads and writes the list of maintainers and their
// post-quantum age recipients (.release-it/maintainers).
//
// Format (version 1), one entry per line, comments start with '#':
//
//	format 1
//	<github-login> <age1pq1... recipient>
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

	"github.com/gesellix/release-it/internal/fsutil"
)

// FormatVersion is the format this version writes. Reading accepts every
// version up to it.
const FormatVersion = 1

// GitHub logins: alphanumeric and single hyphens, not at the start or end,
// at most 39 characters.
var loginPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9]|-[A-Za-z0-9]){0,38}$`)

// Maintainer is one entry of the list.
type Maintainer struct {
	Login     string
	Recipient *age.HybridRecipient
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

// Add adds a maintainer. Logins and recipients must be unique.
func (l *List) Add(login string, recipient *age.HybridRecipient) error {
	if !loginPattern.MatchString(login) {
		return fmt.Errorf("%q is not a valid GitHub login", login)
	}
	if _, ok := l.Find(login); ok {
		return fmt.Errorf("%s is already a maintainer", login)
	}
	for _, m := range l.entries {
		if m.Recipient.String() == recipient.String() {
			return fmt.Errorf("this key already belongs to %s", m.Login)
		}
	}
	l.entries = append(l.entries, Maintainer{Login: login, Recipient: recipient})
	l.sort()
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
				return nil, fmt.Errorf("line %d: format %d is newer than this release-it supports (%d), update release-it", n, v, FormatVersion)
			}
			version = v
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: expected \"<login> <recipient>\"", n)
		}
		rcpt, err := age.ParseHybridRecipient(fields[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %s needs a post-quantum age key (age1pq1...): %w", n, fields[0], err)
		}
		if err := l.Add(fields[0], rcpt); err != nil {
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

// Marshal renders the list in the current format.
func (l *List) Marshal() []byte {
	var b bytes.Buffer
	b.WriteString("# release-it maintainers: GitHub login and post-quantum age public key.\n")
	b.WriteString("# Change this file only through a reviewed pull request.\n")
	fmt.Fprintf(&b, "format %d\n", FormatVersion)
	for _, m := range l.entries {
		fmt.Fprintf(&b, "%s %s\n", m.Login, m.Recipient.String())
	}
	return b.Bytes()
}

// Save writes the list to path.
func (l *List) Save(path string) error {
	return fsutil.WriteFileAtomic(path, l.Marshal(), 0o644)
}
