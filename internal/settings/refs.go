package settings

import (
	"path"
	"strings"
)

// covers reports whether every ref that fits the pattern inner also fits
// outer; both start with refs/. It may miss a case, but never claims one: '*'
// does not match a '/' in GitHub's patterns, as in path.Match, and outer is
// only compared when '*' is its only special character.
func covers(outer, inner string) bool {
	if outer == inner {
		return true
	}
	if strings.ContainsAny(outer, `?[\{`) {
		return false
	}
	ok, err := path.Match(outer, inner)
	return err == nil && ok
}

// disjoint reports whether no ref can fit both patterns, as far as their
// text before the first special character tells.
func disjoint(a, b string) bool {
	a, b = literalPrefix(a), literalPrefix(b)
	return !strings.HasPrefix(a, b) && !strings.HasPrefix(b, a)
}

func literalPrefix(pattern string) string {
	if i := strings.IndexAny(pattern, `*?[\{`); i >= 0 {
		return pattern[:i]
	}
	// Whole: "refs/heads/main" and "refs/heads/main2" are disjoint.
	return pattern + "\x00"
}

// shown is a ref pattern for messages: "tags v*", "branch main".
func shown(ref string) string {
	if t, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		return "tags " + t
	}
	b := strings.TrimPrefix(ref, "refs/heads/")
	if strings.ContainsAny(b, "*?[") {
		return "branches " + b
	}
	return "branch " + b
}

func shownAll(refs []string) string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, shown(r))
	}
	return strings.Join(out, ", ")
}
