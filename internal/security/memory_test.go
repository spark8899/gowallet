package security

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"testing"
)

func TestZeroBytes(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "small slice",
			input: []byte{0x01, 0x02, 0x03, 0x04},
		},
		{
			name:  "larger slice",
			input: bytes.Repeat([]byte{0xff}, 32),
		},
		{
			name:  "empty slice",
			input: []byte{},
		},
		{
			name:  "nil slice",
			input: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ZeroBytes(tt.input)

			for i, b := range tt.input {
				if b != 0 {
					t.Errorf("ZeroBytes() byte at index %d is %d, want 0", i, b)
				}
			}
		})
	}
}

func TestZeroBigInt(t *testing.T) {
	tests := []struct {
		name  string
		input *big.Int
	}{
		{
			name:  "small positive number",
			input: big.NewInt(12345),
		},
		{
			name:  "256-bit private key scalar",
			input: new(big.Int).SetBytes(bytes.Repeat([]byte{0xab}, 32)),
		},
		{
			name:  "negative number",
			input: big.NewInt(-12345),
		},
		{
			name:  "nil big int",
			input: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var backingWords []big.Word
			if tt.input != nil {
				backingWords = tt.input.Bits()
			}

			ZeroBigInt(tt.input)

			if tt.input != nil {
				if tt.input.Sign() != 0 {
					t.Errorf("ZeroBigInt() result is %v, want 0", tt.input)
				}
				// Verify underlying backing array words were actually overwritten.
				for i, w := range backingWords {
					if w != 0 {
						t.Errorf("ZeroBigInt() backing word %d was not zeroed: %x", i, w)
					}
				}
			}
		})
	}
}

func TestZeroECDSAPrivateKey(t *testing.T) {
	// Should not panic on nil
	ZeroECDSAPrivateKey(nil)
	ZeroECDSAPrivateKey(&ecdsa.PrivateKey{})

	d := new(big.Int).SetBytes(bytes.Repeat([]byte{0xef}, 32))
	words := d.Bits()
	key := &ecdsa.PrivateKey{D: d}

	ZeroECDSAPrivateKey(key)

	if key.D.Sign() != 0 {
		t.Errorf("expected key.D to be 0, got %v", key.D)
	}
	for i, w := range words {
		if w != 0 {
			t.Errorf("backing word %d was not zeroed: %x", i, w)
		}
	}
}

func TestSecret(t *testing.T) {
	raw := []byte("super-secret-key-material")
	sec := NewSecret(raw)

	// Mutating original should not affect Secret copy.
	raw[0] = 'X'
	if sec.Bytes()[0] != 's' {
		t.Fatalf("NewSecret did not copy input bytes")
	}

	if got := fmt.Sprintf("%s", sec); got != "[REDACTED]" {
		t.Errorf("String() = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%#v", sec); got != "security.Secret([REDACTED])" {
		t.Errorf("GoString() = %q, want security.Secret([REDACTED])", got)
	}
	if _, err := sec.MarshalText(); !errors.Is(err, ErrSecretSerialization) {
		t.Errorf("MarshalText() err = %v, want ErrSecretSerialization", err)
	}
	if _, err := json.Marshal(sec); !errors.Is(err, ErrSecretSerialization) {
		t.Errorf("json.Marshal() err = %v, want ErrSecretSerialization", err)
	}

	buf := sec.Bytes()
	sec.Zero()

	if sec.Bytes() != nil || sec.Len() != 0 {
		t.Errorf("expected nil/empty bytes after Zero()")
	}
	for i, b := range buf {
		if b != 0 {
			t.Errorf("secret buffer byte %d was not zeroed: %x", i, b)
		}
	}

	// Nil receiver safety
	var nilSec *Secret
	nilSec.Zero()
	if nilSec.Bytes() != nil || nilSec.Len() != 0 {
		t.Errorf("nil Secret should return nil/0")
	}
}

func TestWrapSecret(t *testing.T) {
	buf := []byte{0x01, 0x02, 0x03, 0x04}
	sec := WrapSecret(buf)
	sec.Zero()
	for i, b := range buf {
		if b != 0 {
			t.Errorf("wrapped buffer byte %d not zeroed: %x", i, b)
		}
	}
}

func BenchmarkZeroBytes(b *testing.B) {
	data := make([]byte, 32)
	for i := 0; i < b.N; i++ {
		for j := range data {
			data[j] = 0xff
		}
		ZeroBytes(data)
	}
}
