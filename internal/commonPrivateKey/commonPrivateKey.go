package commonPrivateKey

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/spark8899/gowallet/internal/security"
)

const (
	// MaxBatchGenerate is the maximum number of keys that can be generated in a single batch.
	MaxBatchGenerate = 1000
	privateKeyBytes  = 32
	privateKeyHexLen = privateKeyBytes * 2
)

var (
	// ErrInvalidKeyCount indicates the requested key generation count is out of range.
	ErrInvalidKeyCount = errors.New("number of keys must be between 1 and 1000")
	// ErrInvalidPrivateKeyFormat indicates malformed private key hex input.
	ErrInvalidPrivateKeyFormat = errors.New("invalid private key hex format: expected 64 hex characters")
	// ErrInvalidHashLength indicates a signing hash is not 32 bytes.
	ErrInvalidHashLength = errors.New("hash must be exactly 32 bytes")
	// ErrNilTransaction indicates a nil Ethereum transaction was supplied.
	ErrNilTransaction = errors.New("transaction is nil")
	// ErrInvalidChainID indicates a nil or non-positive chain ID.
	ErrInvalidChainID = errors.New("chain ID must be positive")
)

// KeyPair holds a derived Ethereum address and its sensitive 32-byte private key.
type KeyPair struct {
	Address    string
	PrivateKey *security.Secret
}

// Zero securely wipes the private key bytes in memory.
func (kp *KeyPair) Zero() {
	if kp == nil {
		return
	}
	kp.PrivateKey.Zero()
}

// WriteFormatted writes "address:0x<privateKeyHex>\n" to w without allocating
// an immutable string containing the private key.
func (kp *KeyPair) WriteFormatted(w io.Writer) error {
	if kp == nil || kp.PrivateKey == nil || kp.PrivateKey.Len() != privateKeyBytes {
		return ErrPrivateKeyNil
	}

	var hexBuf [2 + privateKeyHexLen]byte
	defer security.ZeroBytes(hexBuf[:])

	hexBuf[0] = '0'
	hexBuf[1] = 'x'
	hex.Encode(hexBuf[2:], kp.PrivateKey.Bytes())

	if _, err := io.WriteString(w, kp.Address); err != nil {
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

// GenerateKeyPair generates a single validated secp256k1 private key and Ethereum address.
// Callers must invoke kp.Zero() when finished.
func GenerateKeyPair() (*KeyPair, error) {
	privateKey, err := crypto.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}
	defer security.ZeroECDSAPrivateKey(privateKey)

	if err := ValidatePrivateKey(privateKey); err != nil {
		return nil, fmt.Errorf("generated key failed validation: %w", err)
	}

	publicKeyECDSA, ok := privateKey.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("failed to cast public key to ECDSA")
	}

	rawKey := crypto.FromECDSA(privateKey)
	address := crypto.PubkeyToAddress(*publicKeyECDSA).Hex()

	return &KeyPair{
		Address:    address,
		PrivateKey: security.WrapSecret(rawKey),
	}, nil
}

// WriteGeneratedKeys generates num Ethereum key pairs one at a time, writing each
// formatted pair to w and immediately wiping its private key from memory.
func WriteGeneratedKeys(w io.Writer, num int) error {
	if num <= 0 || num > MaxBatchGenerate {
		return fmt.Errorf("%w: got %d", ErrInvalidKeyCount, num)
	}

	for i := 0; i < num; i++ {
		if err := generateAndWriteOne(w); err != nil {
			return err
		}
	}
	return nil
}

func generateAndWriteOne(w io.Writer) error {
	kp, err := GenerateKeyPair()
	if err != nil {
		return err
	}
	defer kp.Zero()

	return kp.WriteFormatted(w)
}

// PrivateKey parses and validates a hex-encoded secp256k1 private key (with optional 0x/0X prefix)
// without converting the input bytes into an immutable string.
// Callers must wipe the returned key using security.ZeroECDSAPrivateKey.
func PrivateKey(privateKeyHex []byte) (*ecdsa.PrivateKey, error) {
	trimmed := bytes.TrimSpace(privateKeyHex)
	if len(trimmed) >= 2 && trimmed[0] == '0' && (trimmed[1] == 'x' || trimmed[1] == 'X') {
		trimmed = trimmed[2:]
	}

	if len(trimmed) != privateKeyHexLen {
		return nil, ErrInvalidPrivateKeyFormat
	}

	var raw [privateKeyBytes]byte
	defer security.ZeroBytes(raw[:])

	if _, err := hex.Decode(raw[:], trimmed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKeyFormat, err)
	}

	privateKey, err := crypto.ToECDSA(raw[:])
	if err != nil {
		return nil, fmt.Errorf("failed to parse ECDSA private key: %w", err)
	}

	if err := ValidatePrivateKey(privateKey); err != nil {
		security.ZeroECDSAPrivateKey(privateKey)
		return nil, err
	}

	return privateKey, nil
}

// PrivateKeyBytes returns the 32-byte raw private key.
// Callers must wipe the returned slice with security.ZeroBytes.
func PrivateKeyBytes(privateKeyHex []byte) ([]byte, error) {
	privateKey, err := PrivateKey(privateKeyHex)
	if err != nil {
		return nil, err
	}
	defer security.ZeroECDSAPrivateKey(privateKey)

	return crypto.FromECDSA(privateKey), nil
}

// PrivateKeyHex returns the 0x-prefixed hex representation of a validated private key.
func PrivateKeyHex(privateKeyHex []byte) (string, error) {
	raw, err := PrivateKeyBytes(privateKeyHex)
	if err != nil {
		return "", err
	}
	defer security.ZeroBytes(raw)

	return hexutil.Encode(raw), nil
}

// PublicKey derives the secp256k1 ECDSA public key from a hex private key.
func PublicKey(privateKeyHex []byte) (*ecdsa.PublicKey, error) {
	privateKey, err := PrivateKey(privateKeyHex)
	if err != nil {
		return nil, err
	}
	defer security.ZeroECDSAPrivateKey(privateKey)

	publicKeyECDSA, ok := privateKey.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("failed to cast public key to ECDSA")
	}

	return publicKeyECDSA, nil
}

// PublicKeyBytes derives the uncompressed 65-byte secp256k1 public key.
func PublicKeyBytes(privateKeyHex []byte) ([]byte, error) {
	publicKey, err := PublicKey(privateKeyHex)
	if err != nil {
		return nil, err
	}

	return crypto.FromECDSAPub(publicKey), nil
}

// PublicKeyHex derives the 0x-prefixed uncompressed hex public key.
func PublicKeyHex(privateKeyHex []byte) (string, error) {
	publicKeyBytes, err := PublicKeyBytes(privateKeyHex)
	if err != nil {
		return "", err
	}

	return hexutil.Encode(publicKeyBytes), nil
}

// Address derives the EIP-55 Ethereum address from a hex private key.
func Address(privateKeyHex []byte) (common.Address, error) {
	privateKey, err := PrivateKey(privateKeyHex)
	if err != nil {
		return common.Address{}, err
	}
	defer security.ZeroECDSAPrivateKey(privateKey)

	publicKeyECDSA, ok := privateKey.Public().(*ecdsa.PublicKey)
	if !ok {
		return common.Address{}, errors.New("failed to cast public key to ECDSA")
	}

	return crypto.PubkeyToAddress(*publicKeyECDSA), nil
}

// AddressBytes derives the 20-byte Ethereum address from a hex private key.
func AddressBytes(privateKeyHex []byte) ([]byte, error) {
	address, err := Address(privateKeyHex)
	if err != nil {
		return nil, err
	}
	return address.Bytes(), nil
}

// AddressHex derives the EIP-55 checksummed Ethereum address string.
func AddressHex(privateKeyHex []byte) (string, error) {
	address, err := Address(privateKeyHex)
	if err != nil {
		return "", err
	}
	return address.Hex(), nil
}

// SignHash signs a 32-byte digest with the provided hex private key.
func SignHash(privateKeyHex []byte, hash []byte) ([]byte, error) {
	if len(hash) != 32 {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidHashLength, len(hash))
	}

	privateKey, err := PrivateKey(privateKeyHex)
	if err != nil {
		return nil, err
	}
	defer security.ZeroECDSAPrivateKey(privateKey)

	return crypto.Sign(hash, privateKey)
}

// SignTxEIP155 signs an Ethereum transaction using EIP-155 replay protection.
func SignTxEIP155(privateKeyHex []byte, tx *types.Transaction, chainID *big.Int) (*types.Transaction, error) {
	if tx == nil {
		return nil, ErrNilTransaction
	}
	if chainID == nil || chainID.Sign() <= 0 {
		return nil, ErrInvalidChainID
	}
	return signTxWithSigner(privateKeyHex, tx, types.NewEIP155Signer(chainID))
}

// SignTx signs an Ethereum transaction using the latest signer for the given chain ID.
func SignTx(privateKeyHex []byte, tx *types.Transaction, chainID *big.Int) (*types.Transaction, error) {
	if tx == nil {
		return nil, ErrNilTransaction
	}
	if chainID == nil || chainID.Sign() <= 0 {
		return nil, ErrInvalidChainID
	}
	return signTxWithSigner(privateKeyHex, tx, types.LatestSignerForChainID(chainID))
}

func signTxWithSigner(privateKeyHex []byte, tx *types.Transaction, signer types.Signer) (*types.Transaction, error) {
	privateKey, err := PrivateKey(privateKeyHex)
	if err != nil {
		return nil, err
	}
	defer security.ZeroECDSAPrivateKey(privateKey)

	expectedAddr := crypto.PubkeyToAddress(privateKey.PublicKey)

	signedTx, err := types.SignTx(tx, signer, privateKey)
	if err != nil {
		return nil, err
	}

	sender, err := types.Sender(signer, signedTx)
	if err != nil {
		return nil, err
	}

	if sender != expectedAddr {
		return nil, fmt.Errorf("signer mismatch: expected %s, got %s", expectedAddr.Hex(), sender.Hex())
	}

	return signedTx, nil
}

// SignData hashes data with Keccak256 and signs the digest.
func SignData(privateKeyHex []byte, mimeType string, data []byte) ([]byte, error) {
	return SignHash(privateKeyHex, crypto.Keccak256(data))
}

// SignText applies EIP-191 personal_sign prefixing and signs the resulting hash.
func SignText(privateKeyHex []byte, text []byte) ([]byte, error) {
	return SignHash(privateKeyHex, accounts.TextHash(text))
}
