package commonPrivateKey

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const testPrivKeyHex = "0x63e21d10fd50155dbba0e7d3f7431a400b84b4c2ac1ee38872f82448fe3ecfb9"
const testPubKeyHex = "0x046005c86a6718f66221713a77073c41291cc3abbfcd03aa4955e9b2b50dbf7f9b6672dad0d46ade61e382f79888a73ea7899d9419becf1d6c9ec2087c1188fa18"
const testAddressHex = "0xC49926C4124cEe1cbA0Ea94Ea31a6c12318df947"

func TestGenerateKeyPairAndWrite(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteGeneratedKeys(&buf, 3); err != nil {
		t.Fatalf("WriteGeneratedKeys() failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	for i, line := range lines {
		parts := strings.Split(line, ":")
		if len(parts) != 2 {
			t.Fatalf("line %d invalid format: %q", i, line)
		}
		if !strings.HasPrefix(parts[0], "0x") || len(parts[0]) != 42 {
			t.Errorf("line %d invalid address: %q", i, parts[0])
		}
		if !strings.HasPrefix(parts[1], "0x") || len(parts[1]) != 66 {
			t.Errorf("line %d invalid private key: %q", i, parts[1])
		}
		derived, err := AddressHex([]byte(parts[1]))
		if err != nil {
			t.Fatalf("line %d AddressHex failed: %v", i, err)
		}
		if derived != parts[0] {
			t.Errorf("line %d address mismatch: got %s want %s", i, derived, parts[0])
		}
	}

	// Boundary validation
	for _, invalid := range []int{0, -1, MaxBatchGenerate + 1} {
		if err := WriteGeneratedKeys(&buf, invalid); !errors.Is(err, ErrInvalidKeyCount) {
			t.Errorf("WriteGeneratedKeys(%d) err = %v, want ErrInvalidKeyCount", invalid, err)
		}
	}
}

func TestPrivateKey(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "0x prefix", input: testPrivKeyHex, wantErr: false},
		{name: "0X uppercase prefix", input: "0X" + strings.TrimPrefix(testPrivKeyHex, "0x"), wantErr: false},
		{name: "no prefix with whitespace", input: "  " + strings.TrimPrefix(testPrivKeyHex, "0x") + "\n", wantErr: false},
		{name: "too short", input: "0x1234", wantErr: true},
		{name: "non-hex", input: "0x" + strings.Repeat("z", 64), wantErr: true},
		{name: "weak small key", input: "0x" + strings.Repeat("0", 63) + "1", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pk, err := PrivateKey([]byte(tt.input))
			if (err != nil) != tt.wantErr {
				t.Fatalf("PrivateKey() err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr {
				got := hexutil.Encode(crypto.FromECDSA(pk))
				if got != testPrivKeyHex {
					t.Errorf("got %s, want %s", got, testPrivKeyHex)
				}
			}
		})
	}
}

func TestPrivateKeyBytes(t *testing.T) {
	privateKeyBytes, err := PrivateKeyBytes([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if hexutil.Encode(privateKeyBytes) != testPrivKeyHex {
		t.Errorf("expected match")
	}
}

func TestPrivateKeyHex(t *testing.T) {
	got, err := PrivateKeyHex([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if got != testPrivKeyHex {
		t.Errorf("got %s, want %s", got, testPrivKeyHex)
	}
}

func TestPublicKey(t *testing.T) {
	publicKey, err := PublicKey([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if hexutil.Encode(crypto.FromECDSAPub(publicKey)) != testPubKeyHex {
		t.Errorf("expected match")
	}
}

func TestPublicKeyBytes(t *testing.T) {
	publicKeyBytes, err := PublicKeyBytes([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if hexutil.Encode(publicKeyBytes) != testPubKeyHex {
		t.Errorf("expected match")
	}
}

func TestPublicKeyHex(t *testing.T) {
	got, err := PublicKeyHex([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if got != testPubKeyHex {
		t.Errorf("got %s, want %s", got, testPubKeyHex)
	}
}

func TestAddress(t *testing.T) {
	address, err := Address([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if address.Hex() != testAddressHex {
		t.Errorf("got %s, want %s", address.Hex(), testAddressHex)
	}
}

func TestAddressBytes(t *testing.T) {
	addressBytes, err := AddressBytes([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ToLower(testAddressHex) != hexutil.Encode(addressBytes) {
		t.Errorf("expected match")
	}
}

func TestAddressHex(t *testing.T) {
	got, err := AddressHex([]byte(testPrivKeyHex))
	if err != nil {
		t.Fatal(err)
	}
	if got != testAddressHex {
		t.Errorf("got %s, want %s", got, testAddressHex)
	}
}

func TestSignHash(t *testing.T) {
	hash := crypto.Keccak256Hash([]byte("hello"))
	sig, err := SignHash([]byte(testPrivKeyHex), hash.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 65 {
		t.Errorf("expected 65-byte signature, got %d", len(sig))
	}

	if _, err := SignHash([]byte(testPrivKeyHex), []byte("short")); !errors.Is(err, ErrInvalidHashLength) {
		t.Errorf("expected ErrInvalidHashLength, got %v", err)
	}
}

func TestSignTxEIP155(t *testing.T) {
	tx := types.NewTransaction(0, common.HexToAddress("0x0"), big.NewInt(1e18), 21000, big.NewInt(21e9), nil)

	signedTx, err := SignTxEIP155([]byte(testPrivKeyHex), tx, big.NewInt(42))
	if err != nil {
		t.Fatal(err)
	}

	v, r, s := signedTx.RawSignatureValues()
	if v.Sign() <= 0 || r.Sign() <= 0 || s.Sign() <= 0 {
		t.Error("expected positive v, r, s values")
	}

	if _, err := SignTxEIP155([]byte(testPrivKeyHex), nil, big.NewInt(42)); !errors.Is(err, ErrNilTransaction) {
		t.Errorf("expected ErrNilTransaction, got %v", err)
	}
	if _, err := SignTxEIP155([]byte(testPrivKeyHex), tx, big.NewInt(0)); !errors.Is(err, ErrInvalidChainID) {
		t.Errorf("expected ErrInvalidChainID, got %v", err)
	}
}

func TestSignTx(t *testing.T) {
	tx := types.NewTransaction(0, common.HexToAddress("0x0"), big.NewInt(1e18), 21000, big.NewInt(21e9), nil)

	signedTx, err := SignTx([]byte(testPrivKeyHex), tx, big.NewInt(42))
	if err != nil {
		t.Fatal(err)
	}

	v, r, s := signedTx.RawSignatureValues()
	if v.Sign() <= 0 || r.Sign() <= 0 || s.Sign() <= 0 {
		t.Error("expected positive v, r, s values")
	}

	if _, err := SignTx([]byte(testPrivKeyHex), nil, big.NewInt(42)); !errors.Is(err, ErrNilTransaction) {
		t.Errorf("expected ErrNilTransaction, got %v", err)
	}
	if _, err := SignTx([]byte(testPrivKeyHex), tx, nil); !errors.Is(err, ErrInvalidChainID) {
		t.Errorf("expected ErrInvalidChainID, got %v", err)
	}
}

func TestSignData(t *testing.T) {
	signedData, err := SignData([]byte(testPrivKeyHex), "text/plain", []byte("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	if len(signedData) != 65 {
		t.Errorf("expected 65-byte signature, got %d", len(signedData))
	}
}

func TestSignText(t *testing.T) {
	signedTextData, err := SignText([]byte(testPrivKeyHex), []byte("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	if len(signedTextData) != 65 {
		t.Errorf("expected 65-byte signature, got %d", len(signedTextData))
	}
}
