package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func executeCmd(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	if stdin != "" {
		root.SetIn(strings.NewReader(stdin))
	}
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func TestCLIBuild(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "gowallet_test")
	cmd := exec.Command("go", "build", "-o", binPath, "../main.go")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Failed to build: %v\nOutput: %s", err, output)
	}
	if _, err := os.Stat(binPath); os.IsNotExist(err) {
		t.Fatal("Binary was not created")
	}
}

func TestVersionCommand(t *testing.T) {
	out, _, err := executeCmd(t, "", "version")
	if err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	if !strings.Contains(out, "Version:") {
		t.Errorf("Expected version output to contain 'Version:', got: %s", out)
	}
}

func TestGenPrivateKeyCommand(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantLines int
		wantErr   bool
	}{
		{name: "Generate 1 key (default)", args: []string{"genPrivateKey"}, wantLines: 1},
		{name: "Generate 3 keys", args: []string{"genPrivateKey", "3"}, wantLines: 3},
		{name: "Generate with -n flag", args: []string{"genPrivateKey", "-n", "2"}, wantLines: 2},
		{name: "Reject non-numeric count", args: []string{"genPrivateKey", "abc"}, wantErr: true},
		{name: "Reject zero count", args: []string{"genPrivateKey", "0"}, wantErr: true},
		{name: "Reject negative count", args: []string{"genPrivateKey", "-n", "-5"}, wantErr: true},
		{name: "Reject excessive count", args: []string{"genPrivateKey", "1001"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := executeCmd(t, "", tt.args...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v (out=%q)", err, tt.wantErr, out)
			}
			if tt.wantErr {
				return
			}

			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) != tt.wantLines {
				t.Fatalf("Expected %d lines, got %d", tt.wantLines, len(lines))
			}

			for i, line := range lines {
				parts := strings.Split(line, ":")
				if len(parts) != 2 {
					t.Errorf("Line %d invalid format: %s", i, line)
					continue
				}
				if !strings.HasPrefix(parts[0], "0x") || len(parts[0]) != 42 {
					t.Errorf("Line %d invalid address: %s", i, parts[0])
				}
				if !strings.HasPrefix(parts[1], "0x") || len(parts[1]) != 66 {
					t.Errorf("Line %d invalid private key: %s", i, parts[1])
				}
			}
		})
	}
}

func TestGetAddressAndPublicKeyCommands(t *testing.T) {
	privKey := "0x63e21d10fd50155dbba0e7d3f7431a400b84b4c2ac1ee38872f82448fe3ecfb9"
	wantAddr := "0xC49926C4124cEe1cbA0Ea94Ea31a6c12318df947"
	wantPub := "0x046005c86a6718f66221713a77073c41291cc3abbfcd03aa4955e9b2b50dbf7f9b6672dad0d46ade61e382f79888a73ea7899d9419becf1d6c9ec2087c1188fa18"

	// Positional arg
	out, _, err := executeCmd(t, "", "getAddress", privKey)
	if err != nil || strings.TrimSpace(out) != wantAddr {
		t.Errorf("getAddress arg: out=%q err=%v, want %s", out, err, wantAddr)
	}

	// Flag -k
	out, _, err = executeCmd(t, "", "getAddress", "-k", privKey)
	if err != nil || strings.TrimSpace(out) != wantAddr {
		t.Errorf("getAddress -k: out=%q err=%v, want %s", out, err, wantAddr)
	}

	// Stdin
	out, _, err = executeCmd(t, privKey+"\n", "getAddress", "--stdin")
	if err != nil || strings.TrimSpace(out) != wantAddr {
		t.Errorf("getAddress --stdin: out=%q err=%v, want %s", out, err, wantAddr)
	}

	// Public key via arg and stdin
	out, _, err = executeCmd(t, "", "getPublicKey", privKey)
	if err != nil || strings.TrimSpace(out) != wantPub {
		t.Errorf("getPublicKey arg: out=%q err=%v, want %s", out, err, wantPub)
	}
	out, _, err = executeCmd(t, privKey, "getPublicKey", "--stdin")
	if err != nil || strings.TrimSpace(out) != wantPub {
		t.Errorf("getPublicKey --stdin: out=%q err=%v, want %s", out, err, wantPub)
	}
}

func TestGenMnemonicCommand(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantWords int
		wantErr   bool
	}{
		{name: "12 words", args: []string{"genMnemonic", "12"}, wantWords: 12},
		{name: "15 words", args: []string{"genMnemonic", "-s", "15"}, wantWords: 15},
		{name: "24 words", args: []string{"genMnemonic", "24"}, wantWords: 24},
		{name: "Default 12 words", args: []string{"genMnemonic"}, wantWords: 12},
		{name: "Invalid word count 13", args: []string{"genMnemonic", "13"}, wantErr: true},
		{name: "Invalid non-numeric", args: []string{"genMnemonic", "abc"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := executeCmd(t, "", tt.args...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			words := strings.Fields(strings.TrimSpace(out))
			if len(words) != tt.wantWords {
				t.Errorf("Expected %d words, got %d", tt.wantWords, len(words))
			}
		})
	}
}

func TestHelpCommand(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		contains []string
	}{
		{name: "Root help", args: []string{"--help"}, contains: []string{"Available Commands", "genPrivateKey", "genMnemonic"}},
		{name: "genPrivateKey help", args: []string{"genPrivateKey", "help"}, contains: []string{"Generate", "private key", "Examples"}},
		{name: "genMnemonic help", args: []string{"genMnemonic", "--help"}, contains: []string{"BIP39", "mnemonic", "12"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := executeCmd(t, "", tt.args...)
			if err != nil {
				t.Fatalf("help command failed: %v", err)
			}
			for _, want := range tt.contains {
				if !strings.Contains(out, want) {
					t.Errorf("Expected output to contain %q, got: %s", want, out)
				}
			}
		})
	}
}

func TestMnToSeedAndGetPathCommands(t *testing.T) {
	mnemonic := "close same tongue random ice cave aim input whale salute squirrel vivid"
	path := "m/44'/60'/0'/0/0"

	// mnToSeed via -m
	seedOut, _, err := executeCmd(t, "", "mnToSeed", "-m", mnemonic)
	if err != nil {
		t.Fatalf("mnToSeed failed: %v", err)
	}
	seedHex := strings.TrimSpace(seedOut)
	if len(seedHex) != 128 {
		t.Fatalf("Expected 128 hex chars, got %d: %s", len(seedHex), seedHex)
	}

	// mnToSeed via --stdin matches -m
	seedStdinOut, _, err := executeCmd(t, mnemonic+"\n", "mnToSeed", "--stdin")
	if err != nil || strings.TrimSpace(seedStdinOut) != seedHex {
		t.Fatalf("mnToSeed --stdin mismatch: out=%q err=%v", seedStdinOut, err)
	}

	// getPath from mnemonic, seed, and stdin all match
	fromMn, _, err := executeCmd(t, "", "getPath", "-m", mnemonic, "-p", path)
	if err != nil {
		t.Fatalf("getPath -m failed: %v", err)
	}
	fromSeed, _, err := executeCmd(t, "", "getPath", "-s", seedHex, "-p", path)
	if err != nil {
		t.Fatalf("getPath -s failed: %v", err)
	}
	fromStdin, _, err := executeCmd(t, mnemonic, "getPath", "--stdin", "-p", path)
	if err != nil {
		t.Fatalf("getPath --stdin failed: %v", err)
	}

	if fromMn != fromSeed || fromMn != fromStdin {
		t.Errorf("getPath outputs differ:\n-m: %s\n-s: %s\n--stdin: %s", fromMn, fromSeed, fromStdin)
	}

	// Passphrase produces a distinct derived key
	withPass, _, err := executeCmd(t, "", "getPath", "-m", mnemonic, "-P", "secret", "-p", path)
	if err != nil {
		t.Fatalf("getPath with passphrase failed: %v", err)
	}
	if withPass == fromMn {
		t.Error("expected different key when using BIP39 passphrase")
	}

	// Reject conflicting flags
	if _, _, err := executeCmd(t, "", "getPath", "-m", mnemonic, "-s", seedHex, "-p", path); err == nil {
		t.Error("expected error when both -m and -s are provided")
	}
	if _, _, err := executeCmd(t, "", "getPath", "-s", seedHex, "-P", "secret", "-p", path); err == nil {
		t.Error("expected error when -P is used with -s")
	}
}

func TestInputValidation(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "getAddress without key", args: []string{"getAddress"}},
		{name: "mnToSeed without mnemonic", args: []string{"mnToSeed"}},
		{name: "getPublicKey without key", args: []string{"getPublicKey"}},
		{name: "getPath without path", args: []string{"getPath", "-m", "close same tongue random ice cave aim input whale salute squirrel vivid"}},
		{name: "getPath without source", args: []string{"getPath", "-p", "m/44'/60'/0'/0/0"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, _, err := executeCmd(t, "", tt.args...)
			if err == nil {
				t.Errorf("Expected error, got success. Output: %s", out)
			}
		})
	}
}
