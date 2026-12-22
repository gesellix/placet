package signing

// Signer is a maintainer who signs vault entries and payloads.
type Signer struct {
	Login string
	Key   *PrivateKey
}

// Verifier knows the maintainers' signing keys (maintainers.List).
type Verifier interface {
	SigningKey(login string) (*PublicKey, bool)
}
