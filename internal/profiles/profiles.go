// Package profiles reads .placet/delivery: named profiles that say which
// workflow job may receive which secrets (spec-v1.md section 5.3).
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
//
// "job" is a pattern for the job's name as GitHub shows it: the job ID or
// its "name:", with matrix values in parentheses ("sign (arm64)"). '*'
// matches any text, '?' one character; "sign (*)" covers every matrix leg.
// deliver learns the name from the API, through the check run ID in the
// job's OIDC token, so a job cannot claim another job's name.
//
// "protected-ref" (true or false) says whether the ref must be covered by
// branch or tag protection; see DefaultRequireProtectedRef.
package profiles

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gesellix/placet/internal/secret"
	"github.com/gesellix/placet/internal/sections"
)

// FormatVersion is the format this version reads and documents.
const FormatVersion = 1

// DefaultRequireProtectedRef applies to profiles without "protected-ref".
const DefaultRequireProtectedRef = true

// maxJobPattern bounds the job pattern; GitHub job names are short.
const maxJobPattern = 200

// Profile allows one workflow job to receive a set of secrets.
type Profile struct {
	Name        string
	Workflow    string
	Job         string // a pattern, see MatchesJob
	Environment string
	Refs        []string
	Secrets     []string
	// RequireProtectedRef refuses refs without branch or tag protection.
	RequireProtectedRef bool

	protectedSet bool
}

// MatchesJob reports whether the job name GitHub shows fits the profile.
func (p *Profile) MatchesJob(name string) bool {
	return glob(p.Job, name)
}

// MatchesRef reports whether a full ref (refs/heads/... or refs/tags/...)
// fits one of the profile's ref patterns.
func (p *Profile) MatchesRef(ref string) bool {
	for _, r := range p.Refs {
		if ok, err := path.Match(r, ref); err == nil && ok {
			return true
		}
	}
	return false
}

// glob matches '*' (any text, also empty) and '?' (one character); every
// other character stands for itself.
func glob(pattern, name string) bool {
	pr, nr := []rune(pattern), []rune(name)
	// Iterative matching with backtracking to the last '*'.
	pi, ni, star, mark := 0, 0, -1, 0
	for ni < len(nr) {
		switch {
		case pi < len(pr) && pr[pi] == '*': // first: the name may hold a '*' too
			star, mark = pi, ni
			pi++
		case pi < len(pr) && (pr[pi] == '?' || pr[pi] == nr[ni]):
			pi++
			ni++
		case star >= 0:
			pi = star + 1
			mark++
			ni = mark
		default:
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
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

// Match returns the profiles for a workflow file whose job pattern fits
// the job name. More than one is ambiguous; the caller refuses then.
func (s *Set) Match(workflow, jobName string) []*Profile {
	var out []*Profile
	for _, p := range s.profiles {
		if p.Workflow == workflow && p.MatchesJob(jobName) {
			out = append(out, p)
		}
	}
	return out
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
	_, err := sections.Format{
		What:        "delivery file",
		MaxVersion:  FormatVersion,
		SectionHint: "[profile]",
		Section: func(header string) error {
			p, err := s.startProfile(header)
			cur = p
			return err
		},
		Set: func(key, value string) error { return cur.set(key, value) },
	}.Parse(r)
	if err != nil {
		return nil, err
	}
	if len(s.profiles) == 0 {
		return nil, errors.New("the delivery file has no profiles")
	}
	for _, p := range s.profiles {
		if !p.protectedSet {
			p.RequireProtectedRef = DefaultRequireProtectedRef
		}
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Set) startProfile(name string) (*Profile, error) {
	if !sections.NamePattern.MatchString(name) {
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

func (p *Profile) set(key, raw string) error {
	values := strings.Fields(raw)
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
		// The whole value: job names may contain spaces.
		if p.Job != "" {
			return fmt.Errorf("job set twice in [%s]", p.Name)
		}
		p.Job = raw
	case "protected-ref":
		if p.protectedSet {
			return fmt.Errorf("protected-ref set twice in [%s]", p.Name)
		}
		switch raw {
		case "true":
			p.RequireProtectedRef = true
		case "false":
			p.RequireProtectedRef = false
		default:
			return fmt.Errorf("protected-ref must be true or false, not %q", raw)
		}
		p.protectedSet = true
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
	if err := validateJobPattern(p.Job); err != nil {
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
		if err := secret.ValidateName(name); err != nil {
			return err
		}
		if seen[name] {
			return fmt.Errorf("secret %q listed twice", name)
		}
		seen[name] = true
	}
	return nil
}

func validateJobPattern(job string) error {
	if job == "" {
		return errors.New("job is required")
	}
	if utf8.RuneCountInString(job) > maxJobPattern {
		return fmt.Errorf("job pattern longer than %d characters", maxJobPattern)
	}
	if !utf8.ValidString(job) {
		return fmt.Errorf("job pattern %q is not valid UTF-8", job)
	}
	for _, r := range job {
		if unicode.IsControl(r) {
			return fmt.Errorf("job pattern %q contains a control character", job)
		}
	}
	return nil
}
