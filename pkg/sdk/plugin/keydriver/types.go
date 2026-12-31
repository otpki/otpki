package keydriver

import (
	"context"
	"crypto"
	"errors"

	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

// ErrActivationLost marks errors proving that a key storage config's stored
// activation credential can no longer authenticate to the backend. for
// example a token rejecting the activation code during re-login. Services that
// hold activation state drop the config's activation entry when they observe
// it, forcing re-activation instead of retrying a dead credential.
var ErrActivationLost = errors.New("key driver activation lost")

// KeyModel is the in-process representation of a key managed by a key driver.
// PublicKey contains the encoded public key representation expected by OTPKI.
type KeyModel struct {
	KeyInfo   *keyPB.Key
	PublicKey []byte
}

// CreateKeyResult is returned after a driver creates a key.
// PluginData may contain opaque driver-specific state that core OTPKI needs to
// persist or return to the caller.
type CreateKeyResult struct {
	Key        *KeyModel
	PluginData *anypb.Any
}

type ImportKeyRequest struct {
	Format   string
	Material []byte
	Password string
}

type ImportKeyResult struct {
	Key        *KeyModel
	PluginData *anypb.Any
}

// DeleteKeyResult is returned after a driver deletes a key.
type DeleteKeyResult struct {
	PluginData *anypb.Any
}

// SignRequest contains the native inputs required by a compiled-in key driver.
// Digest follows crypto.Signer semantics: it may be a message digest or the raw
// message when Opts.HashFunc() returns crypto.Hash(0).
type SignRequest struct {
	Digest []byte
	Opts   crypto.SignerOpts
}

type SignMessageRequest struct {
	Message []byte
	Opts    crypto.SignerOpts
}

// SignResult contains a generated signature.
type SignResult struct {
	Signature []byte
}

// DecryptRequest contains the native inputs required by a compiled-in key
// driver.
type DecryptRequest struct {
	Ciphertext []byte
	Opts       crypto.DecrypterOpts
}

// DecryptResult contains decrypted plaintext.
type DecryptResult struct {
	Plaintext []byte
}

// Plugin is the required compile-time key-driver contract.
type Plugin interface {
	CreateKey(
		ctx context.Context,
		keyInput *keyPB.Key,
		keyConfig *kscPB.KeyStorageConfig,
		activationCode string,
	) (*CreateKeyResult, error)

	GetKey(
		ctx context.Context,
		key *KeyModel,
		keyConfig *kscPB.KeyStorageConfig,
		activationCode string,
	) (*KeyModel, error)

	DeleteKey(
		ctx context.Context,
		key *KeyModel,
		keyConfig *kscPB.KeyStorageConfig,
		activationCode string,
	) (*DeleteKeyResult, error)

	Sign(
		ctx context.Context,
		key *KeyModel,
		keyConfig *kscPB.KeyStorageConfig,
		req *SignRequest,
		activationCode string,
	) (*SignResult, error)

	SignMessage(
		ctx context.Context,
		key *KeyModel,
		keyConfig *kscPB.KeyStorageConfig,
		req *SignMessageRequest,
		activationCode string,
	) (*SignResult, error)

	Decrypt(
		ctx context.Context,
		key *KeyModel,
		keyConfig *kscPB.KeyStorageConfig,
		req *DecryptRequest,
		activationCode string,
	) (*DecryptResult, error)
}

type Importer interface {
	ImportKey(
		ctx context.Context,
		keyInput *keyPB.Key,
		keyConfig *kscPB.KeyStorageConfig,
		req *ImportKeyRequest,
		activationCode string,
	) (*ImportKeyResult, error)
}

// MessageHandler is an optional capability for drivers that expose custom
// plugin-specific operations through the public key-driver message endpoint.
type MessageHandler interface {
	SendKeyDriverMessage(
		ctx context.Context,
		message *anypb.Any,
		keyConfig *kscPB.KeyStorageConfig,
		activationCode string,
	) (*anypb.Any, error)
}

// ActivationValidator is an optional capability for drivers that can validate
// an activation code before a key operation is attempted.
type ActivationValidator interface {
	ValidateActivation(
		ctx context.Context,
		keyConfig *kscPB.KeyStorageConfig,
		activationCode string,
	) error
}

// DeactivationHandler is an optional capability for drivers that hold live
// credential state derived from an activation — for example authenticated
// token sessions — and must tear it down when the key storage config is
// deactivated. It is invoked after the activation store entry is dropped;
// no activation code is supplied because the credential is being forgotten.
type DeactivationHandler interface {
	DeactivateKeyStorageConfig(
		ctx context.Context,
		keyConfig *kscPB.KeyStorageConfig,
	) error
}
