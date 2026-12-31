package partition

import (
	"crypto"
	"math/big"
	"strconv"

	"github.com/otpki/otpki-pkg/helpers"
)

type Mode uint8

const (
	ModeNone Mode = iota
	ModeFixed
	ModeKey
)

type KeyOption func() (string, error)

func WithKeyHash(sha1HexPublicKey string) KeyOption {
	return func() (string, error) {
		return sha1HexPublicKey, nil
	}
}

func WithSigner(signer crypto.Signer) KeyOption {
	return func() (string, error) {
		return KeyToPartitionID(signer.Public())
	}
}

// Generates the Paritition ID for a certificate deterministically based on the mode and certificate data
func GeneratePartitionID(serialNumber *big.Int, mode Mode, numParts int64, keyOpt KeyOption) (string, error) {
	switch mode {
	case ModeKey:
		// Derive Partition ID from signing key bytes
		return keyOpt()
	case ModeFixed:
		// Derive Partition ID from modulus of cert serial number
		numParts := max(1, numParts)
		mod := big.NewInt(0).Mod(serialNumber, big.NewInt(numParts))
		partNum := mod.Int64() + 1 // PartId [1,N] inclusive for N partitions
		return strconv.FormatInt(partNum, 10), nil
	default:
		return "", nil
	}
}

// Generate a deterministic Partition Id from public key bytes
func KeyToPartitionID(pub crypto.PublicKey) (string, error) {
	return helpers.GetKeySHA1Hash(pub) // Aligns with our internal public key hashing
}
