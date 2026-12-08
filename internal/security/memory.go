package security

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"runtime"
)

// ErrSecretSerialization is returned when code attempts to serialize a Secret.
var ErrSecretSerialization = errors.New("refusing to serialize sensitive secret")

// ZeroBytes securely overwrites a byte slice with zeros.
//
// It uses the built-in clear followed by runtime.KeepAlive to reduce the risk
// of dead-store elimination optimizing away the wipe.
func ZeroBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// ZeroBigInt securely overwrites a big.Int's underlying word slice before
// resetting its value to zero.
//
// Note: calling n.SetInt64(0) alone only truncates the internal slice length
// without wiping the backing array words.
func ZeroBigInt(n *big.Int) {
	if n == nil {
		return
	}
	bits := n.Bits()
	if len(bits) > 0 {
		clear(bits)
		runtime.KeepAlive(bits)
	}
	n.SetInt64(0)
}

// ZeroECDSAPrivateKey securely clears the private scalar D of an ECDSA private key.
func ZeroECDSAPrivateKey(key *ecdsa.PrivateKey) {
	if key == nil {
		return
	}
	ZeroBigInt(key.D)
}

// Secret wraps sensitive byte material to prevent accidental logging or
// serialization and to provide an explicit Zero lifecycle method.
type Secret struct {
	data []byte
}

// NewSecret creates a Secret by copying the provided bytes.
// The caller remains responsible for zeroing the original input slice.
func NewSecret(b []byte) *Secret {
	if len(b) == 0 {
		return &Secret{}
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return &Secret{data: cp}
}

// WrapSecret creates a Secret taking direct ownership of b without copying.
// Calling Zero on the returned Secret will wipe b in place.
func WrapSecret(b []byte) *Secret {
	return &Secret{data: b}
}

// Bytes returns the underlying sensitive byte slice.
// Callers must not retain references after Zero() is called.
func (s *Secret) Bytes() []byte {
	if s == nil {
		return nil
	}
	return s.data
}

// Len returns the length of the wrapped secret bytes.
func (s *Secret) Len() int {
	if s == nil {
		return 0
	}
	return len(s.data)
}

// Zero securely wipes the secret bytes in memory and releases the slice.
func (s *Secret) Zero() {
	if s == nil {
		return
	}
	ZeroBytes(s.data)
	s.data = nil
}

// String implements fmt.Stringer to prevent accidental secret leakage in logs.
func (s *Secret) String() string {
	return "[REDACTED]"
}

// GoString implements fmt.GoStringer to prevent accidental secret leakage in %#v formatting.
func (s *Secret) GoString() string {
	return "security.Secret([REDACTED])"
}

// MarshalText prevents accidental text serialization of sensitive data.
func (s *Secret) MarshalText() ([]byte, error) {
	return nil, ErrSecretSerialization
}

// MarshalJSON prevents accidental JSON serialization of sensitive data.
func (s *Secret) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}
