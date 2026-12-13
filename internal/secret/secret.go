// Package secret holds the rules for secrets that every part of placet
// shares: what a name may look like (vault entries, delivery profiles,
// local vaults, requests and payloads) and how large a value may be.
package secret

import (
	"fmt"
	"regexp"
	"strings"
)

var pattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidateName checks that name can be used as a secret name: lowercase
// letters, digits, '.', '_' and '-', starting with a letter or digit, at
// most 64 characters, and not ending in ".age" (the vault's file suffix).
func ValidateName(name string) error {
	if !pattern.MatchString(name) || strings.HasSuffix(name, ".age") {
		return fmt.Errorf("invalid secret name %q: use lowercase letters, digits, '.', '_' and '-' (at most 64)", name)
	}
	return nil
}

// MaxValueSize bounds a secret's value: what vault add reads and what a
// local vault command may print.
const MaxValueSize = 16 << 20
