package hdwallet

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/spark8899/gowallet/internal/security"
)

const (
	derivedPrivKeyBytes  = 32
	derivedPrivKeyHexLen = derivedPrivKeyBytes * 2
)

// DerivedKey holds an Ethereum address and its derived 32-byte private key.
type DerivedKey struct {
	Address    string
	PrivateKey *security.Secret
}

// Zero securely wipes the derived private key material from memory.
func (dk *DerivedKey) Zero() {
	if dk == nil {
		return
	}
	dk.PrivateKey.Zero()
}

// WriteFormatted writes "address:0x<privateKeyHex>\n" directly to w using a
// stack-allocated hex buffer that is wiped before returning.
func (dk *DerivedKey) WriteFormatted(w io.Writer) error {
	if dk == nil || dk.PrivateKey == nil || dk.PrivateKey.Len() != derivedPrivKeyBytes {
		return errors.New("derived private key is empty")
	}

	var hexBuf [2 + derivedPrivKeyHexLen]byte
	defer security.ZeroBytes(hexBuf[:])

	hexBuf[0] = '0'
	hexBuf[1] = 'x'
	hex.Encode(hexBuf[2:], dk.PrivateKey.Bytes())

	if _, err := io.WriteString(w, dk.Address); err != nil {
		return err
	}
	if _, err := w.Write([]byte{':'}); err != nil {
		return err
	}
	if _, err := w.Write(hexBuf[:]); err != nil {
		return err
	}
	_, err := w.Write([]byte{'\n'})
	return err
}

// DeriveFromSeed derives an Ethereum key pair from a BIP32 seed and derivation path.
// All intermediate extended keys and ECDSA scalars are zeroed from memory.
// Callers must call dk.Zero() when finished with the returned DerivedKey.
func DeriveFromSeed(seed []byte, pathStr string) (*DerivedKey, error) {
	if len(seed) == 0 {
		return nil, errors.New("seed is required")
	}
	if len(seed) < hdkeychain.MinSeedBytes || len(seed) > hdkeychain.MaxSeedBytes {
		return nil, fmt.Errorf("invalid seed length: got %d bytes, expected between %d and %d",
			len(seed), hdkeychain.MinSeedBytes, hdkeychain.MaxSeedBytes)
	}

	if err := ValidateDerivationPath(pathStr); err != nil {
		return nil, fmt.Errorf("invalid derivation path: %w", err)
	}

	path, err := accounts.ParseDerivationPath(pathStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse derivation path: %w", err)
	}

	currentKey, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create master key: %w", err)
	}
	defer func() {
		if currentKey != nil {
			currentKey.Zero()
		}
	}()

	// Standard BIP32 derivation, wiping every intermediate extended key immediately.
	for _, n := range path {
		nextKey, err := currentKey.Derive(n)
		currentKey.Zero()
		if err != nil {
			currentKey = nil
			return nil, fmt.Errorf("failed to derive key at path index %d: %w", n, err)
		}
		currentKey = nextKey
	}

	privateKey, err := currentKey.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("failed to get EC private key: %w", err)
	}
	defer privateKey.Zero()

	privateKeyECDSA := privateKey.ToECDSA()
	defer security.ZeroECDSAPrivateKey(privateKeyECDSA)

	publicKeyECDSA, ok := privateKeyECDSA.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("unable to derive ECDSA public key")
	}

	rawPrivKey := crypto.FromECDSA(privateKeyECDSA)
	address := crypto.PubkeyToAddress(*publicKeyECDSA).Hex()

	return &DerivedKey{
		Address:    address,
		PrivateKey: security.WrapSecret(rawPrivKey),
	}, nil
}

// PathFromSeed derives an Ethereum address and hex private key formatted as "address:0xprivateKey".
// Prefer DeriveFromSeed + DerivedKey.WriteFormatted when avoiding immutable private key strings.
func PathFromSeed(seed []byte, pathStr string) (string, error) {
	dk, err := DeriveFromSeed(seed, pathStr)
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
