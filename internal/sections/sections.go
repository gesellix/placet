// Package sections reads the line format that the delivery profiles and
// the local vaults file share:
//
//	format: 1
//	# comment
//	[section header]
//	key: value
//
// The callers give the sections and keys their meaning.
package sections

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// NamePattern is what section names (profiles, local vaults) may look like.
var NamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Format describes one file format.
type Format struct {
	// What names the file in errors, such as "delivery file".
	What string
	// MaxVersion is the newest format version this placet reads.
	MaxVersion int
	// SectionHint is shown when a setting comes before any section, such
	// as "[profile]".
	SectionHint string
	// Section is called with the text between "[" and "]", trimmed.
	Section func(header string) error
	// Set is called with a key and value of the current section, trimmed.
	Set func(key, value string) error
}

// Parse reads r and returns the format version. Errors carry the line
// number.
func (f Format) Parse(r io.Reader) (int, error) {
	version := 0
	inSection := false
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var err error
		switch {
		case version == 0:
			version, err = f.parseVersion(line)
		case strings.HasPrefix(line, "["):
			if !strings.HasSuffix(line, "]") {
				err = fmt.Errorf("malformed section line %q", line)
				break
			}
			err = f.Section(strings.TrimSpace(line[1 : len(line)-1]))
			inSection = true
		case !inSection:
			err = fmt.Errorf("settings must follow a %s line", f.SectionHint)
		default:
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				err = errors.New(`expected "key: value"`)
				break
			}
			err = f.Set(strings.TrimSpace(key), strings.TrimSpace(value))
		}
		if err != nil {
			return 0, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if version == 0 {
		return 0, fmt.Errorf("not a %s: no format line", f.What)
	}
	return version, nil
}

func (f Format) parseVersion(line string) (int, error) {
	key, value, ok := strings.Cut(line, ":")
	if !ok || strings.TrimSpace(key) != "format" {
		return 0, fmt.Errorf("expected \"format: %d\" first", f.MaxVersion)
	}
	value = strings.TrimSpace(value)
	v, err := strconv.Atoi(value)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("invalid format version %q", value)
	}
	if v > f.MaxVersion {
		return 0, fmt.Errorf("format %d is newer than this placet supports (%d), update placet", v, f.MaxVersion)
	}
	return v, nil
}
