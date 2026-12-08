package hdwallet

import (
	"strings"
	"testing"
)

func TestPathFromMnemonic(t *testing.T) {
	tests := []struct {
		name        string
		mnemonic    string
		path        string
		expectError bool
		errorMsg    string
	}{
		{
			name:     "Valid 12-word mnemonic with standard ETH path",
			mnemonic: "close same tongue random ice cave aim input whale salute squirrel vivid",
			path:     "m/44'/60'/0'/0/0",
		},
		{
			name:     "Valid 24-word mnemonic with standard ETH path",
			mnemonic: "armed fantasy witness similar prosper poet throw video cannon original video zone talk swear economy bachelor urban crunch mouse trial joy little smart marble",
			path:     "m/44'/60'/0'/0/0",
		},
		{
			name:        "Empty mnemonic",
			mnemonic:    "",
			path:        "m/44'/60'/0'/0/0",
			expectError: true,
			errorMsg:    "mnemonic is required",
		},
		{
			name:        "Invalid mnemonic",
			mnemonic:    "invalid word word word word word word word word word word word word",
			path:        "m/44'/60'/0'/0/0",
			expectError: true,
			errorMsg:    "mnemonic is invalid",
		},
		{
			name:        "Empty path",
			mnemonic:    "close same tongue random ice cave aim input whale salute squirrel vivid",
			path:        "",
			expectError: true,
			errorMsg:    "invalid derivation path",
		},
		{
			name:        "Invalid path format",
			mnemonic:    "close same tongue random ice cave aim input whale salute squirrel vivid",
			path:        "invalid/path",
			expectError: true,
			errorMsg:    "invalid derivation path",
		},
		{
			name:     "Different account index",
			mnemonic: "close same tongue random ice cave aim input whale salute squirrel vivid",
			path:     "m/44'/60'/1'/0/0",
		},
		{
			name:     "Different address index",
			mnemonic: "close same tongue random ice cave aim input whale salute squirrel vivid",
			path:     "m/44'/60'/0'/0/5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := PathFromMnemonic([]byte(tt.mnemonic), tt.path)

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected error containing '%s', got nil", tt.errorMsg)
				} else if !strings.Contains(err.Error(), tt.errorMsg) {
					t.Errorf("Expected error containing '%s', got '%s'", tt.errorMsg, err.Error())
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

func TestDeriveFromMnemonic_Passphrase(t *testing.T) {
	mnemonic := []byte("close same tongue random ice cave aim input whale salute squirrel vivid")
	path := "m/44'/60'/0'/0/0"

	dk1, err := DeriveFromMnemonic(mnemonic, "", path)
	if err != nil {
		t.Fatal(err)
	}
	defer dk1.Zero()

	dk2, err := DeriveFromMnemonic(mnemonic, "extra-passphrase", path)
	if err != nil {
		t.Fatal(err)
	}
	defer dk2.Zero()

	if dk1.Address == dk2.Address {
		t.Errorf("expected different addresses for different passphrases, both got %s", dk1.Address)
	}
}

func TestPathFromMnemonic_Deterministic(t *testing.T) {
	mnemonic := "close same tongue random ice cave aim input whale salute squirrel vivid"
	path := "m/44'/60'/0'/0/0"

	result1, err := PathFromMnemonic([]byte(mnemonic), path)
	if err != nil {
		t.Fatalf("First call failed: %v", err)
	}
	result2, err := PathFromMnemonic([]byte(mnemonic), path)
	if err != nil {
		t.Fatalf("Second call failed: %v", err)
	}
	if result1 != result2 {
		t.Errorf("Results are not deterministic: '%s' != '%s'", result1, result2)
	}
}

func TestPathFromMnemonic_DifferentPaths(t *testing.T) {
	mnemonic := "close same tongue random ice cave aim input whale salute squirrel vivid"

	result1, err := PathFromMnemonic([]byte(mnemonic), "m/44'/60'/0'/0/0")
	if err != nil {
		t.Fatalf("Path1 failed: %v", err)
	}
	result2, err := PathFromMnemonic([]byte(mnemonic), "m/44'/60'/0'/0/1")
	if err != nil {
		t.Fatalf("Path2 failed: %v", err)
	}
	if result1 == result2 {
		t.Errorf("Different paths should produce different results")
	}

	addr1 := strings.Split(result1, ":")[0]
	addr2 := strings.Split(result2, ":")[0]
	if addr1 == addr2 {
		t.Errorf("Different paths should produce different addresses")
	}
}
