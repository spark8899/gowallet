package hdwallet

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/spark8899/gowallet/internal/security"
	"github.com/tyler-smith/go-bip39"
)

// Bip39GenMnemonic generates a BIP39 mnemonic phrase for the given entropy bit size
// (128, 160, 192, 224, or 256 bits corresponding to 12, 15, 18, 21, or 24 words).
func Bip39GenMnemonic(bitSize int) (string, error) {
	if err := ValidateEntropyBitSize(bitSize); err != nil {
		return "", err
	}

	entropyBytes, err := bip39.NewEntropy(bitSize)
	if err != nil {
		return "", fmt.Errorf("failed to generate entropy: %w", err)
	}
	// Always wipe entropy bytes on every exit path, including validation failures.
	defer security.ZeroBytes(entropyBytes)

	if err := ValidateEntropy(entropyBytes); err != nil {
		return "", fmt.Errorf("entropy validation failed: %w", err)
	}

	mnemonic, err := bip39.NewMnemonic(entropyBytes)
	if err != nil {
		return "", fmt.Errorf("failed to generate mnemonic: %w", err)
	}
	return mnemonic, nil
}

// Bip39MnemonicToSeed validates a BIP39 mnemonic and derives its 64-byte seed
// with an optional BIP39 passphrase.
// Callers must wipe the returned seed slice with security.ZeroBytes.
func Bip39MnemonicToSeed(mnemonic []byte, password string) ([]byte, error) {
	trimmed := bytes.TrimSpace(mnemonic)
	if len(trimmed) == 0 {
		return nil, errors.New("mnemonic is required")
	}

	seed, err := bip39.NewSeedWithErrorChecking(string(trimmed), password)
	if err != nil {
		return nil, errors.New("mnemonic is invalid")
	}
	return seed, nil
}
