// Command release builds the release binaries of placet reproducibly and
// records or checks their SHA-256 checksums in setup/releases.json.
//
// The build uses the committed state only: it exports HEAD with git archive
// into a temporary directory, so uncommitted or untracked files in the
// working tree do not change the checksums.
//
// Before tagging, a maintainer records the checksums (make release-record),
// commits them and tags that commit. The release workflow builds the tagged
// commit again with this command and publishes only if every binary matches
// the recorded checksum. The setup action trusts the checksums of the commit
// it runs at, so a binary on the release page that differs is refused.
//
//	go run ./tools/release -version v0.1.0 -out dist           # build and check
//	go run ./tools/release -version v0.1.0 -out dist -record   # build and record
package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Targets are the platforms release binaries are built for.
var Targets = []Target{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

// Target is one platform.
type Target struct{ OS, Arch string }

// Asset is the file name of the binary on the release page.
func (t Target) Asset() string {
	name := "placet-" + t.OS + "-" + t.Arch
	if t.OS == "windows" {
		name += ".exe"
	}
	return name
}

// ReleasesFormat is the format version of setup/releases.json. The file is
// read only by the setup action of the same commit, so a new format needs no
// reader of the old one.
const ReleasesFormat = 1

// Releases is setup/releases.json.
type Releases struct {
	Format     int    `json:"format"`
	Repository string `json:"repository"`
	// Default is the version the actions of this commit install.
	Default string `json:"default"`
	// Releases maps each version to the checksum of each asset.
	Releases map[string]map[string]string `json:"releases"`
}

var versionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)

// ValidateVersion accepts semantic versions with a leading v.
func ValidateVersion(v string) error {
	if !versionPattern.MatchString(v) {
		return fmt.Errorf("version %q: expected vMAJOR.MINOR.PATCH[-PRERELEASE]", v)
	}
	return nil
}

// Record adds the checksums of version and makes it the default. A recorded
// version is never changed.
func (r *Releases) Record(version string, sums map[string]string) error {
	if _, ok := r.Releases[version]; ok {
		return fmt.Errorf("%s is already recorded; a released version never changes, use a new one", version)
	}
	if err := complete(sums); err != nil {
		return err
	}
	if r.Releases == nil {
		r.Releases = map[string]map[string]string{}
	}
	r.Releases[version] = sums
	r.Default = version
	return nil
}

// Check compares the checksums of a build with the recorded ones.
func (r *Releases) Check(version string, sums map[string]string) error {
	want, ok := r.Releases[version]
	if !ok {
		return fmt.Errorf("%s is not recorded in the releases file; run make release-record VERSION=%s and commit before tagging", version, version)
	}
	var bad []string
	for _, t := range Targets {
		a := t.Asset()
		if want[a] == "" || sums[a] != want[a] {
			bad = append(bad, a)
		}
	}
	if len(want) != len(Targets) {
		bad = append(bad, fmt.Sprintf("(%d recorded assets, %d built)", len(want), len(Targets)))
	}
	if len(bad) > 0 {
		return fmt.Errorf("the build of %s differs from the recorded checksums: %s", version, strings.Join(bad, ", "))
	}
	return nil
}

// legacyAssetPrefix names the assets of releases made before the project was
// renamed to placet (v0.1.0). Their entries stay as recorded.
const legacyAssetPrefix = "release-it-"

// completeRecorded accepts a recorded entry with either asset names.
func completeRecorded(sums map[string]string) error {
	if complete(sums) == nil {
		return nil
	}
	for _, t := range Targets {
		legacy := legacyAssetPrefix + strings.TrimPrefix(t.Asset(), "placet-")
		if len(sums[legacy]) != sha256.Size*2 {
			return fmt.Errorf("no checksum for %s", t.Asset())
		}
	}
	return nil
}

func complete(sums map[string]string) error {
	for _, t := range Targets {
		if len(sums[t.Asset()]) != sha256.Size*2 {
			return fmt.Errorf("no checksum for %s", t.Asset())
		}
	}
	return nil
}

// ParseReleases reads setup/releases.json.
func ParseReleases(data []byte) (*Releases, error) {
	var r Releases
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("releases file: %w", err)
	}
	if r.Format != ReleasesFormat {
		return nil, fmt.Errorf("releases file: format %d, expected %d", r.Format, ReleasesFormat)
	}
	if r.Repository == "" {
		return nil, errors.New("releases file: no repository")
	}
	if r.Default != "" {
		if _, ok := r.Releases[r.Default]; !ok {
			return nil, fmt.Errorf("releases file: default %s is not recorded", r.Default)
		}
	}
	return &r, nil
}

// Marshal writes the file with sorted keys and a final newline.
func (r *Releases) Marshal() []byte {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		panic(err) // maps of strings always marshal
	}
	return append(b, '\n')
}

// GoVersion returns the go line of a go.mod file, such as "1.27.5".
func GoVersion(gomod []byte) (string, error) {
	for _, line := range strings.Split(string(gomod), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "go" {
			return f[1], nil
		}
	}
	return "", errors.New("go.mod has no go line")
}

// SumsFile is the content of SHA256SUMS, in the format of sha256sum.
func SumsFile(sums map[string]string) []byte {
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", sums[n], n)
	}
	return []byte(b.String())
}

// git runs git in the current directory. safe.directory: in the Go image the
// checkout may belong to another user.
func git(stdout io.Writer, args ...string) error {
	cmd := exec.Command("git", append([]string{"-c", "safe.directory=*"}, args...)...)
	cmd.Stdout, cmd.Stderr = stdout, os.Stderr
	return cmd.Run()
}

// exportHead writes the files of HEAD into dir.
func exportHead(dir string) (string, error) {
	var rev bytes.Buffer
	if err := git(&rev, "rev-parse", "HEAD"); err != nil {
		return "", fmt.Errorf("git rev-parse: %w", err)
	}
	var archive bytes.Buffer
	if err := git(&archive, "archive", "--format=tar", "HEAD"); err != nil {
		return "", fmt.Errorf("git archive: %w", err)
	}
	if err := extract(&archive, dir); err != nil {
		return "", err
	}
	return strings.TrimSpace(rev.String()), nil
}

// extract writes the directories and regular files of a tar stream into
// dir. Other entries (links, the pax header git adds) are skipped; paths
// leaving dir are refused.
func extract(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := filepath.FromSlash(h.Name)
		if !filepath.IsLocal(name) {
			return fmt.Errorf("archive entry %q leaves the directory", h.Name)
		}
		path := filepath.Join(dir, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(path, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				return err
			}
			_, err = io.CopyN(f, tr, h.Size)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		}
	}
}

func build(version, out string) (map[string]string, error) {
	out, err := filepath.Abs(out)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	src, err := os.MkdirTemp("", "placet-src-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(src) //nolint:errcheck // a temporary copy of HEAD
	rev, err := exportHead(src)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "Building %s from commit %s (uncommitted changes are not included).\n", version, rev)

	sums := map[string]string{}
	for _, t := range Targets {
		path := filepath.Join(out, t.Asset())
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
			"-ldflags", "-s -w -buildid= -X main.version="+version,
			"-o", path, "./cmd/placet")
		// Everything that changes the output is fixed here; later entries
		// override the caller's environment.
		cmd.Env = append(os.Environ(),
			"CGO_ENABLED=0", "GOOS="+t.OS, "GOARCH="+t.Arch,
			"GOAMD64=v1", "GOARM64=v8.0", "GOEXPERIMENT=", "GOFLAGS=-mod=readonly",
			"GOTOOLCHAIN=local")
		cmd.Dir = src
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("build %s: %w", t.Asset(), err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(data)
		sums[t.Asset()] = hex.EncodeToString(h[:])
	}
	return sums, os.WriteFile(filepath.Join(out, "SHA256SUMS"), SumsFile(sums), 0o644)
}

func run() error {
	version := flag.String("version", "", "the version to build, such as v0.1.0")
	out := flag.String("out", "dist", "output directory")
	record := flag.Bool("record", false, "record the checksums instead of checking them")
	file := flag.String("releases", filepath.Join("setup", "releases.json"), "the releases file")
	flag.Parse()
	if err := ValidateVersion(*version); err != nil {
		return err
	}

	gomod, err := os.ReadFile("go.mod")
	if err != nil {
		return fmt.Errorf("run from the repository root: %w", err)
	}
	want, err := GoVersion(gomod)
	if err != nil {
		return err
	}
	if runtime.Version() != "go"+want {
		return fmt.Errorf("built with %s, but go.mod says go %s: the checksums depend on the Go version", runtime.Version(), want)
	}

	data, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	rel, err := ParseReleases(data)
	if err != nil {
		return err
	}
	if !*record {
		// Fail before building when the version was never recorded.
		if _, ok := rel.Releases[*version]; !ok {
			return rel.Check(*version, nil)
		}
	} else if _, ok := rel.Releases[*version]; ok {
		return rel.Record(*version, nil)
	}

	sums, err := build(*version, *out)
	if err != nil {
		return err
	}
	os.Stdout.Write(SumsFile(sums)) //nolint:errcheck // best effort to the terminal
	if !*record {
		if err := rel.Check(*version, sums); err != nil {
			return err
		}
		fmt.Printf("All %d binaries match the checksums recorded for %s.\n", len(sums), *version)
		return nil
	}
	if err := rel.Record(*version, sums); err != nil {
		return err
	}
	if err := os.WriteFile(*file, rel.Marshal(), 0o644); err != nil {
		return err
	}
	fmt.Printf("Recorded %s in %s as the default. Commit it, then tag that commit %s.\n", *version, *file, *version)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}
