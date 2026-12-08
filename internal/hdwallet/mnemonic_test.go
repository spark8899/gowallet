package hdwallet

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestGenMnemonicBip39(t *testing.T) {
	tests := []struct {
		name     string
		randSize int
		wordsNum int
		wantErr  bool
	}{
		{"rand 128bit", 128, 12, false},
		{"rand 160bit", 160, 15, false},
		{"rand 192bit", 192, 18, false},
		{"rand 224bit", 224, 21, false},
		{"rand 256bit", 256, 24, false},
		{"invalid 100bit", 100, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mnemonic, err := Bip39GenMnemonic(tt.randSize)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Bip39GenMnemonic(%d) err = %v, wantErr %v", tt.randSize, err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			mLen := len(strings.Fields(mnemonic))
			if mLen != tt.wordsNum {
				t.Errorf("Bip39GenMnemonic(%d) got %d words, want %d", tt.randSize, mLen, tt.wordsNum)
			}
		})
	}
}

func TestGenMnemonicBip39_NoBiasFailures(t *testing.T) {
	// Generate 200 mnemonics to ensure healthy CSPRNG outputs are never spuriously rejected.
	for i := 0; i < 200; i++ {
		if _, err := Bip39GenMnemonic(128); err != nil {
			t.Fatalf("iteration %d failed unexpectedly: %v", i, err)
		}
	}
}

func TestMnemonicToSeedBip39(t *testing.T) {
	tests := []struct {
		name     string
		mnemonic string
		seedHex  string
	}{
		{
			name:     "12 words",
			mnemonic: "close same tongue random ice cave aim input whale salute squirrel vivid",
			seedHex:  "126b7f8653ce2b1f05dd78d33c57737df4edf889ee2729338202d164831e2ab43d40d2a26d73739570cf816cb96d766b8d3850258d58c89f7e9901edf13e80a8",
		},
		{
			name:     "15 words",
			mnemonic: "wedding physical genre ill segment junior engage mixture casino cricket license vast screen pond jacket",
			seedHex:  "27345116e47b47bae2e54192808c6b8d1ee6fcc4b783b0983d3876c5d0b514d864566d097e120529d0fafdd747fbfeccaff6d9c0998186980e86d19f441108c8",
		},
		{
			name:     "18 words",
			mnemonic: "obscure radio true scale minimum treat arrange rebel outside charge crowd bargain shock family bus tray short aim",
			seedHex:  "ce1adc78da44f2bfe4084fce26aa2b351c5f687bce1a57fddbd8977a4dca9b5a6b1b948bdd60841e8188736202165c297b7e9f81a6c584732183d6c547db28b5",
		},
		{
			name:     "21 words",
			mnemonic: "ranch same oak comfort recipe you pen suffer slide trap lift floor silent job tiny tennis approve lyrics rain garment lucky",
			seedHex:  "b227b5460a2ac7f5834742428709fb0c83ced9c01716fa0a5e803b2b288ed9e3face38bfc3a3f34e1e6621a6ad5900d2c4f3f1a4fc390d9bd7511d7f01d4a944",
		},
		{
			name:     "24 words",
			mnemonic: "armed fantasy witness similar prosper poet throw video cannon original video zone talk swear economy bachelor urban crunch mouse trial joy little smart marble",
			seedHex:  "8d86bf3b05fc16c80a10b2f608d30e869d12ded99f1453013e834260abed23508422cdf451ba533a935947a05d63e56ce6432ac8c1a5748b04003b83cbbc541a",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantSeed, err := hex.DecodeString(tt.seedHex)
			if err != nil {
				t.Fatal(err)
			}

			seed, err := Bip39MnemonicToSeed([]byte(tt.mnemonic), "")
			if err != nil {
				t.Fatalf("Bip39MnemonicToSeed err: %v", err)
			}

			if !bytes.Equal(seed, wantSeed) {
				t.Errorf("seed mismatch: got %x, want %x", seed, wantSeed)
			}
		})
	}
}

func TestMnemonicToSeedBip39_Passphrase(t *testing.T) {
	mnemonic := []byte("close same tongue random ice cave aim input whale salute squirrel vivid")
	seedNoPass, err := Bip39MnemonicToSeed(mnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	seedWithPass, err := Bip39MnemonicToSeed(mnemonic, "my-secret-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(seedNoPass, seedWithPass) {
		t.Error("expected different seeds with and without BIP39 passphrase")
	}
}
