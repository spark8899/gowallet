package commonPrivateKey

import (
	"crypto/ecdsa"
	"errors"
	"math/big"

	"github.com/ethereum/go-ethereum/crypto"
)

var (
	// ErrPrivateKeyNil indicates the private key or its scalar D is nil.
	ErrPrivateKeyNil = errors.New("private key is nil")
	// ErrInvalidCurve indicates the key does not use the secp256k1 curve.
	ErrInvalidCurve = errors.New("private key must use secp256k1 curve")
	// ErrPrivateKeyZero indicates the private key scalar is zero.
	ErrPrivateKeyZero = errors.New("private key is zero")
	// ErrPrivateKeyNegative indicates the private key scalar is negative.
	ErrPrivateKeyNegative = errors.New("private key is negative")
	// ErrPrivateKeyTooSmall indicates a potentially weak private key.
	ErrPrivateKeyTooSmall = errors.New("private key is too small (potentially weak)")
	// ErrPrivateKeyTooLarge indicates the private key equals or exceeds the curve order.
	ErrPrivateKeyTooLarge = errors.New("private key exceeds curve order")
)

// secp256k1 curve order (n).
var curveOrder = new(big.Int).SetBytes([]byte{
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
	0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
	0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
	0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
})

// minPrivateKey is a defense-in-depth lower bound against trivially small keys.
var minPrivateKey = big.NewInt(1000)

// ValidatePrivateKey checks whether an ECDSA private key meets secp256k1 security requirements.
//
// A valid private key must:
//  1. Be non-nil with a non-nil scalar D
//  2. Use the secp256k1 curve
//  3. Have D in the range [minPrivateKey, n-1] where n is the secp256k1 curve order
func ValidatePrivateKey(privateKey *ecdsa.PrivateKey) error {
	if privateKey == nil || privateKey.D == nil {
		return ErrPrivateKeyNil
	}

	if privateKey.Curve != crypto.S256() {
		return ErrInvalidCurve
	}

	switch privateKey.D.Sign() {
	case 0:
		return ErrPrivateKeyZero
	case -1:
		return ErrPrivateKeyNegative
	}

	if privateKey.D.Cmp(minPrivateKey) < 0 {
		return ErrPrivateKeyTooSmall
	}

	if privateKey.D.Cmp(curveOrder) >= 0 {
		return ErrPrivateKeyTooLarge
	}

	return nil
}
