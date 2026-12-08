package cmd

import (
	"bytes"
	"fmt"
	"io"

	"github.com/spark8899/gowallet/internal/security"
	"github.com/spf13/cobra"
)

const maxStdinSecretBytes = 4096

// NewRootCmd builds a fresh root command tree with isolated per-command state.
func NewRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:          "gowallet",
		Short:        "An Ethereum/EVM cryptocurrency wallet CLI tool",
		Long:         "gowallet is a CLI tool for generating Ethereum/EVM private keys, addresses, and BIP39/BIP32/BIP44 HD wallets.",
		SilenceUsage: true,
	}
	rootCmd.CompletionOptions.DisableDefaultCmd = true

	rootCmd.AddCommand(newVersionCmd())
	rootCmd.AddCommand(newGenPrivateKeyCmd())
	rootCmd.AddCommand(newGetAddressCmd())
	rootCmd.AddCommand(newGetPublicKeyCmd())
	rootCmd.AddCommand(newGenMnemonicCmd())
	rootCmd.AddCommand(newMnToSeedCmd())
	rootCmd.AddCommand(newGetPathCmd())

	return rootCmd
}

// Execute runs the root CLI command.
func Execute() error {
	return NewRootCmd().Execute()
}

// readSecretFromStdin reads sensitive input from r with a bounded size limit.
// Callers must wipe the returned slice with security.ZeroBytes.
func readSecretFromStdin(r io.Reader) ([]byte, error) {
	limited := io.LimitReader(r, maxStdinSecretBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		security.ZeroBytes(raw)
		return nil, fmt.Errorf("failed to read from stdin: %w", err)
	}
	if len(raw) > maxStdinSecretBytes {
		security.ZeroBytes(raw)
		return nil, fmt.Errorf("stdin input exceeds maximum allowed size (%d bytes)", maxStdinSecretBytes)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		security.ZeroBytes(raw)
		return nil, fmt.Errorf("stdin input is empty")
	}

	result := make([]byte, len(trimmed))
	copy(result, trimmed)
	security.ZeroBytes(raw)
	return result, nil
}
