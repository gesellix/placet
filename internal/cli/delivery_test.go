package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestSplitNames(t *testing.T) {
	got := strings.Join(splitNames([]string{"a b", "c,d", "e\nf"}), "|")
	if got != "a|b|c|d|e|f" {
		t.Fatal(got)
	}
}

func TestSetOutputs(t *testing.T) {
	out := filepath.Join(t.TempDir(), "output")
	if err := os.WriteFile(out, []byte("x=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_OUTPUT", out)
	cmd := &cobra.Command{}
	if err := setOutputs(cmd, "dir", "/dev/shm/release-it-1", "artifact", "a"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if string(b) != "x=1\ndir=/dev/shm/release-it-1\nartifact=a\n" {
		t.Fatalf("%q", b)
	}
	if err := setOutputs(cmd, "dir", "a\nb=c"); err == nil {
		t.Fatal("accepted a line break")
	}

	t.Setenv("GITHUB_OUTPUT", "")
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	if err := setOutputs(cmd, "k", "v"); err != nil || buf.String() != "k=v\n" {
		t.Fatalf("%q %v", buf.String(), err)
	}
}
