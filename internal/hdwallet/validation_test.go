package hdwallet

import (
	"bytes"
	"errors"
	"testing"
)

func TestValidateWordCount(t *testing.T) {
	tests := []struct {
		words    int
		wantBits int
		wantErr  bool
	}{
		{12, 128, false},
		{15, 160, false},
		{18, 192, false},
		{21, 224, false},
		{24, 256, false},
		{0, 0, true},
		{-12, 0, true},
		{13, 0, true},
		{32, 0, true},
	}

	for _, tt := range tests {
		got, err := ValidateWordCount(tt.words)
		if (err != nil) != tt.wantErr {
			t.Errorf("ValidateWordCount(%d) err = %v, wantErr %v", tt.words, err, tt.wantErr)
			continue
		}
		if got != tt.wantBits {
			t.Errorf("ValidateWordCount(%d) = %d, want %d", tt.words, got, tt.wantBits)
		}
	}
}

func TestValidateDerivationPath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
		errType error
	}{
		{
			name:    "empty path",
			path:    "",
			wantErr: true,
			errType: ErrInvalidPathFormat,
		},
		{
			name:    "valid BIP44 Ethereum path",
			path:    "m/44'/60'/0'/0/0",
			wantErr: false,
		},
		{
			name:    "valid BIP49 path",
			path:    "m/49'/0'/0'/0/0",
			wantErr: false,
		},
		{
			name:    "valid BIP84 path",
			path:    "m/84'/0'/0'/0/0",
			wantErr: false,
		},
		{
			name:    "valid BIP86 Taproot path",
			path:    "m/86'/0'/0'/0/0",
			wantErr: false,
		},
		{
			name:    "path without m prefix",
			path:    "44'/60'/0'/0/0",
			wantErr: true,
			errType: ErrInvalidPathFormat,
		},
		{
			name:    "path with invalid characters",
			path:    "m/44'/60'/a/0/0",
			wantErr: true,
			errType: ErrInvalidPathFormat,
		},
		{
			name:    "path too deep (11 levels after m)",
			path:    "m/44'/60'/0'/0/0/1/2/3/4/5/6",
			wantErr: true,
			errType: ErrPathTooDeep,
		},
		{
			name:    "valid short path",
			path:    "m/44'",
			wantErr: false,
		},
		{
			name:    "path with invalid purpose",
			path:    "m/99'/60'/0'/0/0",
			wantErr: true,
			errType: ErrInvalidPurpose,
		},
		{
			name:    "unhardened purpose rejected",
			path:    "m/44/60'/0'/0/0",
			wantErr: true,
			errType: ErrPathNotHardened,
		},
		{
			name:    "unhardened coin_type rejected",
			path:    "m/44'/60/0'/0/0",
			wantErr: true,
			errType: ErrPathNotHardened,
		},
		{
			name:    "unhardened account rejected",
			path:    "m/44'/60'/0/0/0",
			wantErr: true,
			errType: ErrPathNotHardened,
		},
		{
			name:    "index overflow exceeding 2^31-1",
			path:    "m/44'/60'/0'/0/2147483648",
			wantErr: true,
			errType: ErrPathIndexOverflow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateDerivationPath(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateDerivationPath(%q) error = %v, wantErr %v", tt.path, err, tt.wantErr)
				return
			}
			if tt.wantErr && tt.errType != nil && !errors.Is(err, tt.errType) {
				t.Errorf("ValidateDerivationPath(%q) error = %v, want %v", tt.path, err, tt.errType)
			}
		})
	}
}

func TestValidateEntropy(t *testing.T) {
	tests := []struct {
		name    string
		entropy []byte
		wantErr bool
		errType error
	}{
		{
			name:    "too short entropy",
			entropy: []byte{0x01, 0x02, 0x03},
			wantErr: true,
			errType: ErrEntropyInvalidLength,
		},
		{
			name:    "invalid bit length (136 bits)",
			entropy: bytes.Repeat([]byte{0x12}, 17),
			wantErr: true,
			errType: ErrEntropyInvalidLength,
		},
		{
			name:    "all zeros (degenerate)",
			entropy: make([]byte, 16),
			wantErr: true,
			errType: ErrEntropyDegenerate,
		},
		{
			name:    "all ones (degenerate)",
			entropy: bytes.Repeat([]byte{0xff}, 16),
			wantErr: true,
			errType: ErrEntropyDegenerate,
		},
		{
			name: "valid 128-bit entropy even with low Hamming weight (no rejection bias)",
			entropy: []byte{
				0x01, 0x00, 0x02, 0x00, 0x04, 0x00, 0x08, 0x00,
				0x10, 0x00, 0x20, 0x00, 0x40, 0x00, 0x80, 0x00,
			},
			wantErr: false,
		},
		{
			name: "valid 256-bit entropy",
			entropy: []byte{
				0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
				0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
				0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
				0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEntropy(tt.entropy)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateEntropy() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && tt.errType != nil && !errors.Is(err, tt.errType) {
				t.Errorf("ValidateEntropy() error = %v, want %v", err, tt.errType)
			}
		})
	}
}
