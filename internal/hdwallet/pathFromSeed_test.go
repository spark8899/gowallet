package hdwallet

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestPathFromSeed(t *testing.T) {
	validSeed := "126b7f8653ce2b1f05dd78d33c57737df4edf889ee2729338202d164831e2ab43d40d2a26d73739570cf816cb96d766b8d3850258d58c89f7e9901edf13e80a8"

	tests := []struct {
		name        string
		seedHex     string
		path        string
		expectError bool
		errorMsg    string
	}{
		{
			name:    "Valid seed with standard ETH path",
			seedHex: validSeed,
			path:    "m/44'/60'/0'/0/0",
		},
		{
			name:        "Empty seed",
			seedHex:     "",
			path:        "m/44'/60'/0'/0/0",
			expectError: true,
			errorMsg:    "seed is required",
		},
		{
			name:        "Short seed (< 16 bytes)",
			seedHex:     "0102030405060708",
			path:        "m/44'/60'/0'/0/0",
			expectError: true,
			errorMsg:    "invalid seed length",
		},
		{
			name:        "Empty path",
			seedHex:     validSeed,
			path:        "",
			expectError: true,
			errorMsg:    "invalid derivation path",
		},
		{
			name:        "Invalid path format",
			seedHex:     validSeed,
			path:        "invalid/path",
			expectError: true,
			errorMsg:    "invalid derivation path",
		},
		{
			name:        "Unhardened account path rejected",
			seedHex:     validSeed,
			path:        "m/44'/60'/0/0/0",
			expectError: true,
			errorMsg:    "invalid derivation path",
		},
		{
			name:    "Different account index",
			seedHex: validSeed,
			path:    "m/44'/60'/1'/0/0",
		},
		{
			name:    "Different address index",
			seedHex: validSeed,
			path:    "m/44'/60'/0'/0/5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seed, err := hex.DecodeString(tt.seedHex)
			if err != nil {
				t.Fatalf("test seed hex decode failed: %v", err)
			}

			result, err := PathFromSeed(seed, tt.path)
			if tt.expectError {
				if err == nil {
					t.Fatalf("Expected error containing %q, got nil (result=%q)", tt.errorMsg, result)
				}
				if result != "" {
					t.Errorf("Expected empty result on error, got %q", result)
				}
				if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error containing %q, got %q", tt.errorMsg, err.Error())
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			parts := strings.Split(result, ":")
			if len(parts) != 2 {
				t.Fatalf("Expected result format 'address:privateKey', got: %s", result)
			}
			if !strings.HasPrefix(parts[0], "0x") || len(parts[0]) != 42 {
				t.Errorf("Invalid address format: %s", parts[0])
			}
			if !strings.HasPrefix(parts[1], "0x") || len(parts[1]) != 66 {
				t.Errorf("Invalid private key format: %s", parts[1])
			}
		})
	}
}

func TestPathFromSeed_Deterministic(t *testing.T) {
	seedHex := "126b7f8653ce2b1f05dd78d33c57737df4edf889ee2729338202d164831e2ab43d40d2a26d73739570cf816cb96d766b8d3850258d58c89f7e9901edf13e80a8"
	seed, _ := hex.DecodeString(seedHex)
	path := "m/44'/60'/0'/0/0"

	result1, err := PathFromSeed(seed, path)
	if err != nil {
		t.Fatalf("First call failed: %v", err)
	}
	result2, err := PathFromSeed(seed, path)
	if err != nil {
		t.Fatalf("Second call failed: %v", err)
	}
	if result1 != result2 {
		t.Errorf("Results are not deterministic: %q != %q", result1, result2)
	}
}

func TestPathFromSeed_DifferentPaths(t *testing.T) {
	seedHex := "126b7f8653ce2b1f05dd78d33c57737df4edf889ee2729338202d164831e2ab43d40d2a26d73739570cf816cb96d766b8d3850258d58c89f7e9901edf13e80a8"
	seed, _ := hex.DecodeString(seedHex)

	result1, err := PathFromSeed(seed, "m/44'/60'/0'/0/0")
	if err != nil {
		t.Fatalf("Path1 failed: %v", err)
	}
	result2, err := PathFromSeed(seed, "m/44'/60'/0'/0/1")
	if err != nil {
		t.Fatalf("Path2 failed: %v", err)
	}
	if result1 == result2 {
		t.Error("Different paths should produce different results")
	}
}

func TestPathFromSeed_MnemonicConsistency(t *testing.T) {
	mnemonic := "close same tongue random ice cave aim input whale salute squirrel vivid"
	path := "m/44'/60'/0'/0/0"

	resultFromMnemonic, err := PathFromMnemonic([]byte(mnemonic), path)
	if err != nil {
		t.Fatalf("PathFromMnemonic failed: %v", err)
	}

	seed, err := Bip39MnemonicToSeed([]byte(mnemonic), "")
	if err != nil {
		t.Fatalf("Bip39MnemonicToSeed failed: %v", err)
	}

	resultFromSeed, err := PathFromSeed(seed, path)
	if err != nil {
		t.Fatalf("PathFromSeed failed: %v", err)
	}

	if resultFromMnemonic != resultFromSeed {
		t.Errorf("Mismatch between PathFromMnemonic and PathFromSeed:\nMnemonic: %s\nSeed: %s", resultFromMnemonic, resultFromSeed)
	}
}

func BenchmarkPathFromSeed(b *testing.B) {
	seedHex := "126b7f8653ce2b1f05dd78d33c57737df4edf889ee2729338202d164831e2ab43d40d2a26d73739570cf816cb96d766b8d3850258d58c89f7e9901edf13e80a8"
	seed, _ := hex.DecodeString(seedHex)
	path := "m/44'/60'/0'/0/0"

	for i := 0; i < b.N; i++ {
		_, _ = PathFromSeed(seed, path)
	}
}
