package workflows

import "testing"

// FuzzParse: workflow files come from pull requests. Nothing panics.
func FuzzParse(f *testing.F) {
	f.Add([]byte("on: push\npermissions: {id-token: write}\njobs:\n  a:\n    environment: {name: release}\n    uses: ./.github/workflows/b.yml\n"))
	f.Add([]byte("on: [push, pull_request]\njobs: {a: {permissions: write-all, strategy: {matrix: {a: [1]}}}}\n"))
	f.Add([]byte("on: &a {push: *a}\njobs: {a: null}\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		w, err := Parse("a.yml", data)
		if err != nil {
			return
		}
		w.Events()
		w.SetsPermissions()
		for _, id := range w.JobIDs() {
			w.MayRequestIDToken(id)
			_ = w.Jobs[id].EnvironmentName()
		}
		// A workflow that calls itself must come to an end.
		w.Candidates(func(string) *File { return w })
	})
}
