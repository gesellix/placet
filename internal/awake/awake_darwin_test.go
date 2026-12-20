package awake

import (
	"slices"
	"testing"
)

func TestCaffeinateWatchesOurProcess(t *testing.T) {
	got := command(42).Args
	if want := []string{caffeinate, "-i", "-w", "42"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
