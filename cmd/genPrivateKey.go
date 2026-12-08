package cmd

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/spark8899/gowallet/internal/commonPrivateKey"
	"github.com/spark8899/gowallet/internal/security"
	"github.com/spf13/cobra"
)

func newGenPrivateKeyCmd() *cobra.Command {
	var number int

	cmd := &cobra.Command{
		Use:     "genPrivateKey [count]",
		Short:   "Generate a new random private key",
		Long:    "Generate one or more secure, random secp256k1 private keys using crypto/rand.",
		Example: `  gowallet genPrivateKey 5`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if args[0] == "help" {
					return cmd.Help()
				}
				n, err := strconv.Atoi(args[0])
				if err != nil {
					return fmt.Errorf("invalid count %q: %w", args[0], err)
				}
				number = n
			}
			return commonPrivateKey.WriteGeneratedKeys(cmd.OutOrStdout(), number)
		},
	}

	cmd.Flags().IntVarP(&number, "num", "n", 1, "generated quantity (1-1000)")
	return cmd
}

func newGetAddressCmd() *cobra.Command {
	var privateKey string
	var fromStdin bool

	cmd := &cobra.Command{
		Use:     "getAddress [private_key]",
		Short:   "Derive an Ethereum address from a private key",
		Long:    "Derive an EIP-55 Ethereum address from a given secp256k1 private key.",
		Example: "  gowallet getAddress <private_key_hex>\n  echo <private_key_hex> | gowallet getAddress --stdin",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if args[0] == "help" {
					return cmd.Help()
				}
				privateKey = args[0]
			}

			keyBytes, err := loadPrivateKeyInput(cmd, privateKey, fromStdin)
			if err != nil {
				return err
			}
			defer security.ZeroBytes(keyBytes)

			address, err := commonPrivateKey.AddressHex(keyBytes)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), address)
			return err
		},
	}

	cmd.Flags().StringVarP(&privateKey, "key", "k", "", "private key (hex)")
	cmd.Flags().BoolVar(&fromStdin, "stdin", false, "read private key from stdin")
	return cmd
}

func newGetPublicKeyCmd() *cobra.Command {
	var privateKey string
	var fromStdin bool

	cmd := &cobra.Command{
		Use:     "getPublicKey [private_key]",
		Short:   "Derive a public key from a private key",
		Long:    "Derive an uncompressed secp256k1 public key from a given private key.",
		Example: "  gowallet getPublicKey <private_key_hex>\n  echo <private_key_hex> | gowallet getPublicKey --stdin",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				if args[0] == "help" {
					return cmd.Help()
				}
				privateKey = args[0]
			}

			keyBytes, err := loadPrivateKeyInput(cmd, privateKey, fromStdin)
			if err != nil {
				return err
			}
			defer security.ZeroBytes(keyBytes)

			publicKey, err := commonPrivateKey.PublicKeyHex(keyBytes)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), publicKey)
			return err
		},
	}

	cmd.Flags().StringVarP(&privateKey, "key", "k", "", "private key (hex)")
	cmd.Flags().BoolVar(&fromStdin, "stdin", false, "read private key from stdin")
	return cmd
}

func loadPrivateKeyInput(cmd *cobra.Command, privateKey string, fromStdin bool) ([]byte, error) {
	if fromStdin {
		return readSecretFromStdin(cmd.InOrStdin())
	}
	if privateKey == "" {
		return nil, errors.New("private key is required: provide it as an argument, use -k flag, or pass --stdin")
	}
	return []byte(privateKey), nil
}
