// Package signing provides a maintainer's hybrid post-quantum signing key:
// Ed25519 together with ML-DSA-65 (FIPS 204), both from the standard
// library. A signature is valid only if both parts verify, so it holds as
// long as either scheme does, the same reasoning as age's hybrid recipients.
//
// Text encodings, with a version in the prefix:
//
//	public key:  release-it-sig1:<base64url(ed25519 public key || ML-DSA-65 public key)>
//	private key: RELEASE-IT-SIG-SECRET-1:<base64url(ed25519 seed || ML-DSA-65 seed)>
package signing

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	publicPrefix  = "release-it-sig1:"
	privatePrefix = "RELEASE-IT-SIG-SECRET-1:"

	edSeedSize = ed25519.SeedSize
	mlSeedSize = mldsa.PrivateKeySize
)

var params = mldsa.MLDSA65()

// PublicKey verifies signatures.
type PublicKey struct {
	ed ed25519.PublicKey
	ml *mldsa.PublicKey
}

// PrivateKey makes signatures.
type PrivateKey struct {
	edSeed []byte
	mlSeed []byte
	ed     ed25519.PrivateKey
	edPub  ed25519.PublicKey
	ml     *mldsa.PrivateKey
}

// Generate creates a new signing key.
func Generate() (*PrivateKey, error) {
	seed := make([]byte, edSeedSize+mlSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return fromSeed(seed)
}

func fromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != edSeedSize+mlSeedSize {
		return nil, errors.New("signing key: wrong length")
	}
	ml, err := mldsa.NewPrivateKey(params, seed[edSeedSize:])
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	k := &PrivateKey{
		edSeed: append([]byte(nil), seed[:edSeedSize]...),
		mlSeed: append([]byte(nil), seed[edSeedSize:]...),
		ml:     ml,
	}
	k.ed = ed25519.NewKeyFromSeed(k.edSeed)
	pub, ok := k.ed.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing key: unexpected Ed25519 public key type")
	}
	k.edPub = pub
	return k, nil
}

// ParsePrivateKey reads the text form of a private key.
func ParsePrivateKey(s string) (*PrivateKey, error) {
	rest, ok := strings.CutPrefix(s, privatePrefix)
	if !ok {
		return nil, errors.New("not a release-it signing key")
	}
	seed, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return fromSeed(seed)
}

// String returns the text form of the private key. It is secret.
func (k *PrivateKey) String() string {
	return privatePrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), k.edSeed...), k.mlSeed...))
}

// Public returns the public key.
func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{ed: k.edPub, ml: k.ml.PublicKey()}
}

// Sign signs message for a purpose. The context separates purposes: a
// signature made for one context does not verify for another.
func (k *PrivateKey) Sign(context string, message []byte) ([]byte, error) {
	edSig, err := k.ed.Sign(nil, message, &ed25519.Options{Context: context})
	if err != nil {
		return nil, err
	}
	mlSig, err := k.ml.Sign(rand.Reader, message, &mldsa.Options{Context: context})
	if err != nil {
		return nil, err
	}
	return append(edSig, mlSig...), nil
}

// ParsePublicKey reads the text form of a public key.
func ParsePublicKey(s string) (*PublicKey, error) {
	rest, ok := strings.CutPrefix(s, publicPrefix)
	if !ok {
		return nil, fmt.Errorf("not a release-it signing key (%s...)", publicPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if len(b) <= ed25519.PublicKeySize {
		return nil, errors.New("signing key: too short")
	}
	ml, err := mldsa.NewPublicKey(params, b[ed25519.PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return &PublicKey{ed: ed25519.PublicKey(append([]byte(nil), b[:ed25519.PublicKeySize]...)), ml: ml}, nil
}

// String returns the text form of the public key.
func (p *PublicKey) String() string {
	return publicPrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), p.ed...), p.ml.Bytes()...))
}

// Equal reports whether both keys are the same.
func (p *PublicKey) Equal(o *PublicKey) bool {
	return o != nil && p.ed.Equal(o.ed) && p.ml.Equal(o.ml)
}

// Verify checks a signature made with Sign for the same context. Both the
// Ed25519 and the ML-DSA part must verify.
func (p *PublicKey) Verify(context string, message, sig []byte) error {
	if len(sig) <= ed25519.SignatureSize {
		return errors.New("signature too short")
	}
	if err := ed25519.VerifyWithOptions(p.ed, message, sig[:ed25519.SignatureSize], &ed25519.Options{Context: context}); err != nil {
		return errors.New("the signature does not verify")
	}
	if err := mldsa.Verify(p.ml, message, sig[ed25519.SignatureSize:], &mldsa.Options{Context: context}); err != nil {
		return errors.New("the signature does not verify")
	}
	return nil
}
