package secret

import "testing"

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"a", "android-keystore", "store.token_2", "0"} {
		if err := ValidateName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "A", "-a", ".a", "a/b", "..", "x.age", "a b", string(make([]byte, 65))} {
		if err := ValidateName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
