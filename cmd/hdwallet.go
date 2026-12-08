package cmd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spark8899/gowallet/internal/hdwallet"
	"github.com/spark8899/gowallet/internal/security"
	"github.com/spf13/cobra"
)

func newGenMnemonicCmd() *cobra.Command {
	var size int

	cmd := &cobra.Command{
		Use:     "genMnemonic [size]",
		Short:   "Generate a BIP39 mnemonic phrase",
		Long:    "Generate a BIP39 mnemonic phrase. Supported sizes: 12, 15, 18, 21, 24 words.",
		Example: `  gowallet genMnemonic 12`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if args[0] == "help" {
					return cmd.Help()
				}
				s, err := strconv.Atoi(args[0])
				if err != nil {
					return fmt.Errorf("invalid mnemonic size %q: %w", args[0], err)
				}
				size = s
			}

			bitSize, err := hdwallet.ValidateWordCount(size)
			if err != nil {
				return err
			}

			mnemonic, err := hdwallet.Bip39GenMnemonic(bitSize)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), mnemonic)
			return err
		},
	}

	cmd.Flags().IntVarP(&size, "size", "s", 12, "word count of mnemonic (12, 15, 18, 21, 24)")
	return cmd
}

func newMnToSeedCmd() *cobra.Command {
	var mnemonicStr string
	var passphrase string
	var fromStdin bool

	cmd := &cobra.Command{
		Use:     "mnToSeed [mnemonic]",
		Short:   "Convert a mnemonic phrase to a deterministic seed",
		Long:    "Convert a BIP39 mnemonic phrase to a deterministic seed (hex encoded).",
		Example: "  gowallet mnToSeed \"apple banana ...\"\n  echo \"apple banana ...\" | gowallet mnToSeed --stdin",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if args[0] == "help" {
					return cmd.Help()
				}
				mnemonicStr = strings.Join(args, " ")
			}

			var mnemonicBts []byte
			var err error
			if fromStdin {
				mnemonicBts, err = readSecretFromStdin(cmd.InOrStdin())
				if err != nil {
					return err
				}
			} else {
				if mnemonicStr == "" {
					return errors.New("mnemonic is required: provide it as an argument, use -m flag, or pass --stdin")
				}
				mnemonicBts = []byte(mnemonicStr)
			}
			defer security.ZeroBytes(mnemonicBts)

			seedBts, err := hdwallet.Bip39MnemonicToSeed(mnemonicBts, passphrase)
			if err != nil {
				return err
			}
			defer security.ZeroBytes(seedBts)

			hexBuf := make([]byte, hex.EncodedLen(len(seedBts)))
			defer security.ZeroBytes(hexBuf)
			hex.Encode(hexBuf, seedBts)

			out := cmd.OutOrStdout()
			if _, err := out.Write(hexBuf); err != nil {
				return err
			}
			_, err = out.Write([]byte{'\n'})
			return err
		},
	}

	cmd.Flags().StringVarP(&mnemonicStr, "mnemonic", "m", "", "BIP39 mnemonic phrase")
	cmd.Flags().StringVarP(&passphrase, "passphrase", "P", "", "optional BIP39 passphrase")
	cmd.Flags().BoolVar(&fromStdin, "stdin", false, "read mnemonic from stdin")
	return cmd
}

func newGetPathCmd() *cobra.Command {
	var seedStr string
	var mnemonicStr string
	var passphrase string
	var path string
	var fromStdin bool

	cmd := &cobra.Command{
		Use:   "getPath",
		Short: "Derive Ethereum keys/addresses from a derivation path",
		Long:  "Derive an Ethereum address and private key from a BIP39 mnemonic or BIP32 seed using a derivation path (e.g., m/44'/60'/0'/0/0).",
		Example: `  gowallet getPath -m "apple banana ..." -p "m/44'/60'/0'/0/0"
  gowallet getPath -s <seed_hex> -p "m/44'/60'/0'/0/0"
  echo "apple banana ..." | gowallet getPath --stdin -p "m/44'/60'/0'/0/0"`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 && args[0] == "help" {
				return cmd.Help()
			}
			if path == "" {
				return errors.New("path is required: use -p flag")
			}

			sources := 0
			if mnemonicStr != "" {
				sources++
			}
			if seedStr != "" {
				sources++
			}
			if fromStdin {
				sources++
			}
			if sources == 0 {
				return errors.New("either seed (-s), mnemonic (-m), or --stdin is required")
			}
			if sources > 1 {
				return errors.New("specify only one secret source: -m, -s, or --stdin")
			}

			if fromStdin {
				stdinBytes, err := readSecretFromStdin(cmd.InOrStdin())
				if err != nil {
					return err
				}
				defer security.ZeroBytes(stdinBytes)

				dk, err := hdwallet.DeriveFromMnemonic(stdinBytes, passphrase, path)
				if err != nil {
					return err
				}
				defer dk.Zero()
				return dk.WriteFormatted(cmd.OutOrStdout())
			}

			if mnemonicStr != "" {
				mnemonicBts := []byte(mnemonicStr)
				defer security.ZeroBytes(mnemonicBts)

				dk, err := hdwallet.DeriveFromMnemonic(mnemonicBts, passphrase, path)
				if err != nil {
					return err
				}
				defer dk.Zero()
				return dk.WriteFormatted(cmd.OutOrStdout())
			}

			if passphrase != "" {
				return errors.New("passphrase (-P) is only valid with a mnemonic, not a raw seed (-s)")
			}

			seedHexBts := bytes.TrimSpace([]byte(seedStr))
			defer security.ZeroBytes(seedHexBts)

			if len(seedHexBts) >= 2 && seedHexBts[0] == '0' && (seedHexBts[1] == 'x' || seedHexBts[1] == 'X') {
				seedHexBts = seedHexBts[2:]
			}

			seedBts := make([]byte, hex.DecodedLen(len(seedHexBts)))
			defer security.ZeroBytes(seedBts)

			n, err := hex.Decode(seedBts, seedHexBts)
			if err != nil {
				return fmt.Errorf("error decoding seed hex: %w", err)
			}

			dk, err := hdwallet.DeriveFromSeed(seedBts[:n], path)
			if err != nil {
				return err
			}
			defer dk.Zero()
			return dk.WriteFormatted(cmd.OutOrStdout())
		},
	}

	cmd.Flags().StringVarP(&seedStr, "seed", "s", "", "hex-encoded BIP32 seed")
	cmd.Flags().StringVarP(&path, "path", "p", "", "BIP32/44 derivation path, e.g. \"m/44'/60'/0'/0/0\"")
	cmd.Flags().StringVarP(&mnemonicStr, "mnemonic", "m", "", "BIP39 mnemonic phrase")
	cmd.Flags().StringVarP(&passphrase, "passphrase", "P", "", "optional BIP39 passphrase (for mnemonic)")
	cmd.Flags().BoolVar(&fromStdin, "stdin", false, "read mnemonic from stdin")
	return cmd
}
