package hdwallet

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/spark8899/gowallet/internal/security"
)

// DeriveFromMnemonic validates a BIP39 mnemonic and derivation path, generates the seed
// (with an optional BIP39 passphrase), derives the Ethereum key pair, and wipes the seed.
// Callers must call dk.Zero() when finished with the returned DerivedKey.
func DeriveFromMnemonic(mnemonic []byte, passphrase string, pathStr string) (*DerivedKey, error) {
	if len(bytes.TrimSpace(mnemonic)) == 0 {
		return nil, errors.New("mnemonic is required")
	}

	// Validate path before running PBKDF2 seed derivation.
	if err := ValidateDerivationPath(pathStr); err != nil {
		return nil, fmt.Errorf("invalid derivation path: %w", err)
	}

	seed, err := Bip39MnemonicToSeed(mnemonic, passphrase)
	if err != nil {
		return nil, err
	}
	defer security.ZeroBytes(seed)

	return DeriveFromSeed(seed, pathStr)
}

// PathFromMnemonic derives an Ethereum address and hex private key formatted as "address:0xprivateKey"
// using an empty BIP39 passphrase.
// Prefer DeriveFromMnemonic + DerivedKey.WriteFormatted when avoiding immutable private key strings.
func PathFromMnemonic(mnemonic []byte, pathStr string) (string, error) {
	dk, err := DeriveFromMnemonic(mnemonic, "", pathStr)
	if err != nil {
		return "", err
	}
	defer dk.Zero()

	var buf bytes.Buffer
	if err := dk.WriteFormatted(&buf); err != nil {
		return "", err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	res := string(out)
	security.ZeroBytes(buf.Bytes())
	return res, nil
}
