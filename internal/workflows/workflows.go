// Package workflows reads the parts of GitHub Actions workflow files that
// placet's checks need.
package workflows

import (
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Dir is where GitHub looks for workflows.
const Dir = ".github/workflows"

// File is the part of a workflow file the checks read.
type File struct {
	Path        string         `yaml:"-"`
	On          yaml.Node      `yaml:"on"`
	Permissions yaml.Node      `yaml:"permissions"`
	Jobs        map[string]Job `yaml:"jobs"`
}

// Job is one job of a workflow file.
type Job struct {
	Name        string    `yaml:"name"`
	Uses        string    `yaml:"uses"`
	Environment yaml.Node `yaml:"environment"`
	Permissions yaml.Node `yaml:"permissions"`
	Strategy    struct {
		Matrix yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
}

// Parse reads the workflow file at path.
func Parse(path string, data []byte) (*File, error) {
	f := &File{Path: path}
	if err := yaml.Unmarshal(data, f); err != nil {
		return nil, err
	}
	return f, nil
}

// JobIDs returns the IDs of the jobs, sorted.
func (f *File) JobIDs() []string { return slices.Sorted(maps.Keys(f.Jobs)) }

// Events returns the events that start the workflow.
func (f *File) Events() []string {
	var out []string
	switch f.On.Kind {
	case yaml.ScalarNode:
		out = append(out, f.On.Value)
	case yaml.SequenceNode:
		for _, n := range f.On.Content {
			out = append(out, n.Value)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(f.On.Content); i += 2 {
			out = append(out, f.On.Content[i].Value)
		}
	}
	return out
}

// SetsPermissions reports whether the file says what GITHUB_TOKEN may do,
// for the workflow or for each of its jobs. Otherwise the repository's
// default applies.
func (f *File) SetsPermissions() bool {
	if !f.Permissions.IsZero() {
		return true
	}
	for _, j := range f.Jobs {
		if j.Permissions.IsZero() {
			return false
		}
	}
	return len(f.Jobs) > 0
}

// MayRequestIDToken reports whether the file gives the job
// "id-token: write".
func (f *File) MayRequestIDToken(id string) bool {
	n := f.Jobs[id].Permissions
	if n.IsZero() {
		n = f.Permissions
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "write-all"
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "id-token" {
				return n.Content[i+1].Value == "write"
			}
		}
	}
	return false
}

// EnvironmentName reads "environment: name" or "environment: {name: ...}".
func (j Job) EnvironmentName() string {
	n := j.Environment
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "name" {
				return n.Content[i+1].Value
			}
		}
	}
	return ""
}

// shownName is the name GitHub shows for the job, and whether the file
// alone tells it: a name with an expression, or a matrix job without a
// name (GitHub appends the matrix values), does not.
func (j Job) shownName(id string) (string, bool) {
	if strings.Contains(j.Name, "${{") || (j.Name == "" && !j.Strategy.Matrix.IsZero()) {
		return "", false
	}
	if j.Name == "" {
		return id, true
	}
	return j.Name, true
}

// Candidate is a job that may receive secrets: a job of the workflow, or a
// job of a workflow it calls (GitHub shows it as "caller / called").
type Candidate struct {
	ID          string // the job ID, "caller/called" for a called workflow's job
	Shown       string // the name GitHub shows; "" when the file does not tell it
	Environment string
	// File and Job are where the job is written.
	File, Job string
}

// Candidates lists the jobs of f, and for a job that calls a workflow of
// this repository (uses: ./.github/workflows/x.yml), the jobs of that
// workflow, one level deep; load reads it, nil if it cannot. Calls of
// workflows in other repositories are returned apart: their jobs cannot be
// read from here.
func (f *File) Candidates(load func(path string) *File) (jobs []Candidate, remote []string) {
	for _, id := range f.JobIDs() {
		job := f.Jobs[id]
		shown, known := job.shownName(id)
		switch {
		case job.Uses == "":
			if !known {
				shown = ""
			}
			jobs = append(jobs, Candidate{ID: id, Shown: shown, Environment: job.EnvironmentName(), File: f.Path, Job: id})
		case strings.HasPrefix(job.Uses, "./"):
			called := load(strings.TrimPrefix(job.Uses, "./"))
			if called == nil {
				continue
			}
			for _, cid := range called.JobIDs() {
				cjob := called.Jobs[cid]
				cshown, cknown := cjob.shownName(cid)
				full := ""
				if known && cknown && cjob.Uses == "" {
					full = shown + " / " + cshown
				}
				jobs = append(jobs, Candidate{ID: id + "/" + cid, Shown: full, Environment: cjob.EnvironmentName(), File: called.Path, Job: cid})
			}
		default:
			remote = append(remote, id)
		}
	}
	return jobs, remote
}
