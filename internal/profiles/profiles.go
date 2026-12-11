// Package profiles reads .release-it/delivery: named profiles that say which
// workflow job may receive which secrets (SPEC.md section 5.3).
//
// Format (version 1), comments start with '#':
//
//	format: 1
//
//	[android]
//	workflow:    .github/workflows/android.yml
//	job:         build-apk
//	environment: release
//	ref:         refs/tags/v*
//	secrets:     android-keystore android-keystore-password
//
// Each setting is a key, a colon, and its value. "ref" and "secrets" take
// several values, separated by spaces, and may be repeated.
package profiles

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/gesellix/release-it/internal/delivery"
	"github.com/gesellix/release-it/internal/vault"
)

// FormatVersion is the format this version reads and documents.
const FormatVersion = 1

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Profile allows one workflow job to receive a set of secrets.
type Profile struct {
	Name        string
	Workflow    string
	Job         string
	Environment string
	Refs        []string
	Secrets     []string
}

// Allows reports whether the profile lists the secret.
func (p *Profile) Allows(secret string) bool {
	for _, s := range p.Secrets {
		if s == secret {
			return true
		}
	}
	return false
}

// Set is the parsed file.
type Set struct {
	profiles []*Profile
}

// Profiles returns the profiles in file order.
func (s *Set) Profiles() []*Profile {
	return append([]*Profile(nil), s.profiles...)
}

// Find returns the profile for a workflow file and job.
func (s *Set) Find(workflow, job string) (*Profile, bool) {
	for _, p := range s.profiles {
		if p.Workflow == workflow && p.Job == job {
			return p, true
		}
	}
	return nil, false
}

// Workflows returns the distinct workflow files, sorted.
func (s *Set) Workflows() []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range s.profiles {
		if !seen[p.Workflow] {
			seen[p.Workflow] = true
			out = append(out, p.Workflow)
		}
	}
	sort.Strings(out)
	return out
}

// Load reads the file at path.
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

// Parse reads a delivery file.
func Parse(r io.Reader) (*Set, error) {
	s := &Set{}
	var cur *Profile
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
			p, err := s.startProfile(line)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n, err)
			}
			cur = p
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("line %d: settings must follow a [profile] line", n)
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\"", n)
		}
		if err := cur.set(strings.TrimSpace(key), strings.Fields(value)); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if version == 0 {
		return nil, errors.New("not a delivery file: no format line")
	}
	if len(s.profiles) == 0 {
		return nil, errors.New("the delivery file has no profiles")
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return s, nil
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
		return 0, fmt.Errorf("format %d is newer than this release-it supports (%d), update release-it", v, FormatVersion)
	}
	return v, nil
}

func (s *Set) startProfile(line string) (*Profile, error) {
	if !strings.HasSuffix(line, "]") {
		return nil, fmt.Errorf("malformed profile line %q", line)
	}
	name := strings.TrimSpace(line[1 : len(line)-1])
	if !namePattern.MatchString(name) {
		return nil, fmt.Errorf("invalid profile name %q: lowercase letters, digits, '_' and '-'", name)
	}
	for _, p := range s.profiles {
		if p.Name == name {
			return nil, fmt.Errorf("profile %q defined twice", name)
		}
	}
	p := &Profile{Name: name}
	s.profiles = append(s.profiles, p)
	return p, nil
}

func (p *Profile) set(key string, values []string) error {
	if len(values) == 0 {
		return fmt.Errorf("%s needs a value", key)
	}
	single := func(dst *string) error {
		if len(values) != 1 {
			return fmt.Errorf("%s takes one value", key)
		}
		if *dst != "" {
			return fmt.Errorf("%s set twice in [%s]", key, p.Name)
		}
		*dst = values[0]
		return nil
	}
	switch key {
	case "workflow":
		return single(&p.Workflow)
	case "job":
		return single(&p.Job)
	case "environment":
		return single(&p.Environment)
	case "ref":
		p.Refs = append(p.Refs, values...)
	case "secrets":
		p.Secrets = append(p.Secrets, values...)
	default:
		return fmt.Errorf("unknown setting %q", key)
	}
	return nil
}

func (s *Set) validate() error {
	type key struct{ workflow, job string }
	seen := map[key]string{}
	for _, p := range s.profiles {
		if err := p.validate(); err != nil {
			return fmt.Errorf("[%s]: %w", p.Name, err)
		}
		k := key{p.Workflow, p.Job}
		if other, ok := seen[k]; ok {
			return fmt.Errorf("[%s] and [%s] both cover job %s of %s", other, p.Name, p.Job, p.Workflow)
		}
		seen[k] = p.Name
	}
	return nil
}

func (p *Profile) validate() error {
	if !strings.HasPrefix(p.Workflow, ".github/workflows/") ||
		(!strings.HasSuffix(p.Workflow, ".yml") && !strings.HasSuffix(p.Workflow, ".yaml")) ||
		strings.Contains(p.Workflow, "..") {
		return fmt.Errorf("workflow %q must be a file in .github/workflows/", p.Workflow)
	}
	if err := delivery.ValidateJob(p.Job); err != nil {
		return err
	}
	if p.Environment == "" {
		return errors.New("environment is required")
	}
	if len(p.Refs) == 0 {
		return errors.New("at least one ref pattern is required, for example refs/tags/v*")
	}
	for _, r := range p.Refs {
		if !strings.HasPrefix(r, "refs/tags/") && !strings.HasPrefix(r, "refs/heads/") {
			return fmt.Errorf("ref %q must start with refs/tags/ or refs/heads/", r)
		}
		if _, err := path.Match(r, ""); err != nil {
			return fmt.Errorf("ref pattern %q: %w", r, err)
		}
	}
	if len(p.Secrets) == 0 {
		return errors.New("secrets is required")
	}
	seen := map[string]bool{}
	for _, name := range p.Secrets {
		if err := vault.ValidateName(name); err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("secret %q listed twice", name)
		}
		seen[name] = true
	}
	return nil
}
