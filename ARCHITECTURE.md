# gowallet Architecture

`gowallet` follows a standard Go CLI application architecture, emphasizing separation of concerns between the command-line interface and the core business logic.

## High-Level Overview

The project is structured into three main layers:

1.  **Entry Point**: `main.go` bootstraps the application.
2.  **Interface Layer (`cmd/`)**: Built with [Cobra](https://github.com/spf13/cobra). Handles argument parsing, flags, and user interaction.
3.  **Domain/Logic Layer (`internal/`)**: Contains the core cryptographic and wallet logic, isolated from the CLI interface.

## Architecture Diagram

```mermaid
graph TD
    subgraph Entry ["Entry Point"]
        Main[main.go]
    end

    subgraph CLI ["Interface Layer (cmd/)"]
        Root[root.go]
        GenPriv[genPrivateKeyCmd]
        GenMnemonic[genMnemonicCmd]
        GetAddr[getAddressCmd]
        GetPub[getPublicKeyCmd]
        MnToSeed[mnToSeedCmd]
        GetPath[getPathCmd]
        Version[versionCmd]
        
        Main --> Root
        Root --> GenPriv
        Root --> GenMnemonic
        Root --> GetAddr
        Root --> GetPub
        Root --> MnToSeed
        Root --> GetPath
        Root --> Version
    end

    subgraph Core ["Core Logic (internal/)"]
        subgraph CP ["commonPrivateKey"]
            direction TB
            GenKeyLogic[GetGenerateKey]
            AddrLogic[AddressHex]
            PubLogic[PublicKeyHex]
        end

        subgraph HD ["hdwallet"]
            direction TB
            Bip39Gen[Bip39GenMnemonic]
            MnToSeed[Bip39MnemonicToSeed]
            PathMn[PathFromMnemonic]
            PathSeed[PathFromSeed]
        end
    end

    subgraph Deps ["External Dependencies"]
        Cobra[spf13/cobra]
        BtcSuite[btcsuite/btcd]
        GoEth[ethereum/go-ethereum]
        Bip39[tyler-smith/go-bip39]
        Crypto[x/crypto]
    end

    %% Relationships
    GenPriv --> GenKeyLogic
    GetAddr --> AddrLogic
    GetPub --> PubLogic

    GenMnemonic --> Bip39Gen
    MnToSeed --> MnToSeed
    GetPath --> PathMn
    GetPath --> PathSeed
    
    %% Dependency Usage
    Root -.-> Cobra
    HD -.-> Bip39
    HD -.-> BtcSuite
    CP -.-> GoEth
    CP -.-> Crypto
```

## Module Description

### `cmd`
Responsible for the CLI user experience.
- **`root.go`**: Defines the base command and global configuration.
- **`genPrivateKey.go`**: Commands for single-key operations (ETH style keys)
    - `genPrivateKey`: Generate random private keys
    - `getAddress`: Derive address from private key
    - `getPublicKey`: Derive public key from private key
- **`hdwallet.go`**: Commands for Hierarchical Deterministic (HD) wallet operations (BIP39/32/44)
    - `genMnemonic`: Generate BIP39 mnemonic phrases
    - mnToSeed: Convert mnemonic to seed
    - getPath: Derive keys from mnemonic or seed using derivation paths
    - **version.go**: Outputs build version, git commit, and build time

### `internal`
Contains the business logic. Code here is not importable by external projects, ensuring encapsulation.

- **`commonPrivateKey`**:
    - Handles random private key generation using `crypto/rand`
    - Converts private keys to Public Keys (ECDSA/Secp256k1)
    - Derives Ethereum addresses from public keys
    - Transaction signing (EIP155 and latest standards)
    - Message signing capabilities
    - **`validation.go`**: Private key strength validation

- **`hdwallet`**:
    - Implements BIP39 (Mnemonic generation, validation, and passphrase support)
    - Implements BIP32/BIP44 (Hierarchical Deterministic Wallets for Ethereum/EVM)
    - Handles derivation paths (e.g., `m/44'/60'/0'/0/0`)
    - Supports both mnemonic-based and seed-based key derivation
    - **`validation.go`**: Derivation path and entropy validation

- **`security`**:
    - **`memory.go`**: Secure memory zeroing (`ZeroBytes`, `ZeroBigInt`, `ZeroECDSAPrivateKey`) and `Secret` wrapper

## Testing

The project includes comprehensive test coverage:

### Test Structure
- **Unit Tests**: Located in `*_test.go` files alongside source code
- **Integration Tests**: CLI command testing in `cmd/cmd_test.go`
- **Test Coverage**: Covers critical paths, edge cases, and error handling

### Running Tests
```bash
# Run all tests
go test ./...

# Run with verbose output
go test ./... -v

# Run specific package
go test ./internal/hdwallet -v
go test ./internal/commonPrivateKey -v

# Run with coverage
go test ./... -cover

# Generate coverage report
go test ./... -coverprofile=coverage.out
go tool cover -html=coverage.out

# Run benchmarks
go test ./internal/hdwallet -bench=.
```

### Key Test Files
- `internal/commonPrivateKey/commonPrivateKey_test.go`: Private key operations
- `internal/hdwallet/mnemonic_test.go`: BIP39 mnemonic tests
- `internal/hdwallet/pathFromMnemonic_test.go`: HD wallet path derivation
- `internal/hdwallet/pathFromSeed_test.go`: Seed-based derivation
- `cmd/cmd_test.go`: CLI integration tests

## Build Process

### Development Build
```bash
go build -o gowallet main.go
```

### Production Build (with version info)
```bash
make build
```

The build process injects:
- Version from git tags and commit count
- Git commit hash
- Build timestamp

### CI/CD
The project uses GitHub Actions for:
- Automated builds for multiple platforms (Linux, macOS, Windows)
- ARM64 support (darwin/arm64, windows/arm64, linux/arm64)
- Automatic releases with checksums
- Version information embedded in binaries

## Security Considerations

### Cryptographic Security
- Private keys are generated using Go's `crypto/rand` package (CSPRNG)
- Mnemonic generation follows BIP39 specification
- HD wallet derivation follows BIP32 and BIP44 standards
- All cryptographic operations use well-tested libraries
- No private key material is logged or persisted by the tool

### Built-in Validations

**Private Key Validation** (`commonPrivateKey/validation.go`):
- Verifies keys use the secp256k1 curve
- Ensures keys are within valid range [1000, n-1] where n is the secp256k1 curve order
- Rejects nil, zero, negative, or out-of-range scalars

**Entropy Validation** (`hdwallet/validation.go`):
- Enforces valid BIP39 entropy sizes (128, 160, 192, 224, 256 bits)
- Detects degenerate RNG output (all 0x00 or all 0xff) without introducing statistical rejection bias on CSPRNG output

**Derivation Path Validation** (`hdwallet/validation.go`):
- Validates BIP32 format: `m/level1/level2/.../levelN`
- Enforces maximum depth (10 levels) and uint31 index bounds (`<= 2^31 - 1`)
- Validates standard BIP purpose codes (44, 49, 84, 86)
- Enforces hardened notation (`'`) on purpose, coin_type, and account levels

**Memory Safety** (`security/memory.go`):
- Explicit wiping of byte slices (`clear` + `runtime.KeepAlive`), `big.Int` backing words (`n.Bits()`), intermediate BIP32 extended keys, and ECDSA private keys
- `security.Secret` wrapper blocks accidental logging (`[REDACTED]`) and JSON/text serialization
- CLI commands use Cobra `RunE` (no `os.Exit` inside handlers) so `defer` cleanup always executes

## Development Guidelines

### Code Quality
- Error handling: All errors are properly checked and wrapped
- Comments: Public APIs are documented
- Testing: New features require corresponding tests
- Linting: Code passes `go vet` and follows Go best practices

### Adding New Commands
1. Define command in `cmd/` directory
2. Implement business logic in `internal/`
3. Add tests for both CLI interface and core logic
4. Update help documentation and examples
5. Add usage examples to README

