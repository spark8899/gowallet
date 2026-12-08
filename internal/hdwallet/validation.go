package hdwallet

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	// ErrInvalidPathFormat indicates the path doesn't match BIP32 format.
	ErrInvalidPathFormat = errors.New("invalid derivation path format")
	// ErrPathTooDeep indicates the derivation path has too many levels.
	ErrPathTooDeep = errors.New("derivation path is too deep")
	// ErrInvalidPurpose indicates an unsupported BIP purpose value.
	ErrInvalidPurpose = errors.New("invalid purpose in derivation path")
	// ErrPathNotHardened indicates a BIP44/49/84/86 hardened level is missing '.
	ErrPathNotHardened = errors.New("derivation path level must be hardened")
	// ErrPathIndexOverflow indicates a path index exceeds the BIP32 uint31 limit (2^31 - 1).
	ErrPathIndexOverflow = errors.New("derivation path index exceeds maximum allowed value")
	// ErrInvalidMnemonicSize indicates an unsupported BIP39 mnemonic word count or entropy bit size.
	ErrInvalidMnemonicSize = errors.New("invalid mnemonic size: supported word counts are 12, 15, 18, 21, 24")
	// ErrEntropyInvalidLength indicates entropy length is not a valid BIP39 bit size.
	ErrEntropyInvalidLength = errors.New("invalid entropy length: must be 128, 160, 192, 224, or 256 bits")
	// ErrEntropyDegenerate indicates entropy consists of all identical degenerate bytes (all 0x00 or all 0xff).
	ErrEntropyDegenerate = errors.New("entropy is degenerate (all zeros or all ones)")
)

const (
	maxPathDepth = 10 // Maximum derivation levels after 'm'
)

// pathRegex matches BIP32 paths such as m/44'/60'/0'/0/0.
var pathRegex = regexp.MustCompile(`^m(/\d+'?)+$`)

// ValidateWordCount validates a BIP39 word count (12, 15, 18, 21, 24)
// and returns the corresponding entropy bit size.
func ValidateWordCount(words int) (int, error) {
	switch words {
	case 12:
		return 128, nil
	case 15:
		return 160, nil
	case 18:
		return 192, nil
	case 21:
		return 224, nil
	case 24:
		return 256, nil
	default:
		return 0, fmt.Errorf("%w: got %d", ErrInvalidMnemonicSize, words)
	}
}

// ValidateEntropyBitSize checks whether bitSize is a valid BIP39 entropy length.
func ValidateEntropyBitSize(bitSize int) error {
	switch bitSize {
	case 128, 160, 192, 224, 256:
		return nil
	default:
		return fmt.Errorf("%w: got %d bits", ErrEntropyInvalidLength, bitSize)
	}
}

// ValidateDerivationPath validates a BIP32/BIP44 derivation path.
//
// A valid path must:
//  1. Start with 'm' and have at least one derivation level
//  2. Follow the format m/level1/level2/.../levelN
//  3. Not exceed maxPathDepth levels after 'm'
//  4. Have every index within [0, 2^31-1] to prevent BIP32 hardened bit overflow
//  5. Use a standard BIP purpose (44, 49, 84, or 86) with hardened notation (')
//     on the purpose, coin_type (if present), and account (if present) levels
func ValidateDerivationPath(pathStr string) error {
	if pathStr == "" || !pathRegex.MatchString(pathStr) {
		return ErrInvalidPathFormat
	}

	parts := strings.Split(pathStr, "/")
	levels := parts[1:] // Exclude leading "m"
	if len(levels) > maxPathDepth {
		return fmt.Errorf("%w: depth %d exceeds maximum %d", ErrPathTooDeep, len(levels), maxPathDepth)
	}

	for i, lvl := range levels {
		hardened := strings.HasSuffix(lvl, "'")
		numStr := strings.TrimSuffix(lvl, "'")

		idx, err := strconv.ParseUint(numStr, 10, 64)
		if err != nil || idx > math.MaxInt32 {
			return fmt.Errorf("%w: level %d (%q)", ErrPathIndexOverflow, i+1, lvl)
		}

		// Level 0 = purpose, Level 1 = coin_type, Level 2 = account.
		// Per BIP43/44/49/84/86 these top levels MUST be hardened to prevent
		// parent key recovery if an extended public key and a child private key leak.
		if i == 0 {
			switch idx {
			case 44, 49, 84, 86:
			default:
				return fmt.Errorf("%w: %d (expected 44, 49, 84, or 86)", ErrInvalidPurpose, idx)
			}
			if !hardened {
				return fmt.Errorf("%w: purpose %q", ErrPathNotHardened, lvl)
			}
		} else if (i == 1 || i == 2) && !hardened {
			return fmt.Errorf("%w: level %d (%q)", ErrPathNotHardened, i+1, lvl)
		}
	}

	return nil
}

// ValidateEntropy performs sanity validation on BIP39 entropy bytes without
// introducing statistical rejection bias on healthy CSPRNG outputs.
//
// It verifies:
//  1. Valid BIP39 byte length (16, 20, 24, 28, or 32 bytes)
//  2. Entropy is not trivially degenerate (all 0x00 or all 0xff)
func ValidateEntropy(entropy []byte) error {
	if err := ValidateEntropyBitSize(len(entropy) * 8); err != nil {
		return err
	}

	allZero := true
	allOnes := true
	for _, b := range entropy {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allOnes = false
		}
		if !allZero && !allOnes {
			return nil
		}
	}

	return ErrEntropyDegenerate
}
