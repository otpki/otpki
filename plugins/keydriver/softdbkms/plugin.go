package softdbkms

import (
	"context"
	"crypto"
	"crypto/rand"

	extSigner "github.com/otpki/iogo/crypto/signer"
	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
	"github.com/otpki/otpki/pkg/localhelpers"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"go.step.sm/crypto/pemutil"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/password"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	softdbkmspb "github.com/otpki/otpki/plugins/keydriver/softdbkms/gen/otpki/public/plugin/key_driver/softdbkms/v1"
)

type Plugin struct{}

var (
	_ keydriver.Plugin              = (*Plugin)(nil)
	_ keydriver.Importer            = (*Plugin)(nil)
	_ keydriver.ActivationValidator = (*Plugin)(nil)
)

func NewPlugin() (*Plugin, error) {
	return &Plugin{}, nil
}

func (p *Plugin) CreateKey(ctx context.Context, keyInput *keyPB.Key, keyConfig *kscPB.KeyStorageConfig, _ string) (*keydriver.CreateKeyResult, error) {
	pub, priv, err := p.buildKeyPair(ctx, keyInput)
	if err != nil {
		return nil, err
	}
	keyModel, pluginData, err := p.buildKeyModel(ctx, keyInput, keyConfig, pub, priv)
	if err != nil {
		return nil, err
	}
	return &keydriver.CreateKeyResult{Key: keyModel, PluginData: pluginData}, nil
}

func (p *Plugin) ImportKey(ctx context.Context, keyInput *keyPB.Key, keyConfig *kscPB.KeyStorageConfig, req *keydriver.ImportKeyRequest, _ string) (*keydriver.ImportKeyResult, error) {
	if keyInput == nil {
		return nil, ErrSoftDBKMSKeyInvalid.New(ctx, "key is required")
	}
	if req == nil {
		return nil, ErrSoftDBKMSKeyInvalid.New(ctx, "import request is required")
	}
	if len(req.Material) == 0 {
		return nil, ErrSoftDBKMSKeyInvalid.New(ctx, "key material is required")
	}

	priv, err := parseImportMaterial(req.Format, req.Material, req.Password)
	if err != nil {
		return nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "normalize private key")
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, ErrSoftDBKMSKeyStateInvalid.New(ctx, "private key does not support signing")
	}

	keyInfo := proto.CloneOf(keyInput)
	keyInfo.KeyType, err = localhelpers.DetermineKeyType(priv)
	if err != nil {
		return nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "infer key type")
	}
	keyModel, pluginData, err := p.buildKeyModel(ctx, keyInfo, keyConfig, signer.Public(), priv)
	if err != nil {
		return nil, err
	}
	return &keydriver.ImportKeyResult{Key: keyModel, PluginData: pluginData}, nil
}

func (p *Plugin) buildKeyModel(ctx context.Context, keyInput *keyPB.Key, keyConfig *kscPB.KeyStorageConfig, pub crypto.PublicKey, priv crypto.PrivateKey) (*keydriver.KeyModel, *anypb.Any, error) {
	privBytes, err := helpers.MarshalPrivateKey(priv)
	if err != nil {
		return nil, nil, ErrSoftDBKMSOperationFailed.Wrapf(ctx, err, "marshal private key")
	}
	pubBytes, err := helpers.MarshalPublicKey(pub)
	if err != nil {
		return nil, nil, ErrSoftDBKMSOperationFailed.Wrapf(ctx, err, "marshal public key")
	}

	keyInfo := proto.CloneOf(keyInput)
	keyInfo.KeyConfigData, err = anypb.New(&softdbkmspb.SoftDBKMSKeyInfo{KeyDataBytes: privBytes})
	if err != nil {
		return nil, nil, ErrSoftDBKMSOperationFailed.Wrapf(ctx, err, "marshal softdbkms key data")
	}

	var pluginData *anypb.Any
	if keyConfig != nil {
		pluginData = keyConfig.PluginData
	}
	return &keydriver.KeyModel{KeyInfo: keyInfo, PublicKey: pubBytes}, pluginData, nil
}

func parseImportMaterial(format string, material []byte, password string) (crypto.PrivateKey, error) {
	if format != "pkcs8-der" {
		priv, _, err := helpers.ParseAndNormalizePrivateKeyToPKCS8PEM(material, password)
		return priv, err
	}

	priv, err := x509.ParsePKCS8PrivateKey(material)
	if err == nil || password == "" {
		return priv, err
	}
	decrypted, err := pemutil.DecryptPKCS8PrivateKey(material, []byte(password))
	if err != nil {
		return nil, err
	}
	return x509.ParsePKCS8PrivateKey(decrypted)
}

func (p *Plugin) GetKey(_ context.Context, keyModel *keydriver.KeyModel, _ *kscPB.KeyStorageConfig, _ string) (*keydriver.KeyModel, error) {
	return keyModel, nil
}

func (p *Plugin) DeleteKey(_ context.Context, _ *keydriver.KeyModel, keyConfig *kscPB.KeyStorageConfig, _ string) (*keydriver.DeleteKeyResult, error) {
	return &keydriver.DeleteKeyResult{PluginData: keyConfig.PluginData}, nil
}

func (p *Plugin) Sign(ctx context.Context, keyModel *keydriver.KeyModel, _ *kscPB.KeyStorageConfig, req *keydriver.SignRequest, _ string) (*keydriver.SignResult, error) {
	return p.doSigning(ctx, keyModel, req.Digest, req.Opts,
		func(signer crypto.MessageSigner, data []byte, opts crypto.SignerOpts) ([]byte, error) {
			return signer.Sign(rand.Reader, data, opts)
		})
}

func (p *Plugin) SignMessage(ctx context.Context, keyModel *keydriver.KeyModel, _ *kscPB.KeyStorageConfig, req *keydriver.SignMessageRequest, _ string) (*keydriver.SignResult, error) {
	return p.doSigning(ctx, keyModel, req.Message, req.Opts,
		func(signer crypto.MessageSigner, data []byte, opts crypto.SignerOpts) ([]byte, error) {
			return signer.SignMessage(rand.Reader, data, opts)
		})
}

func (p *Plugin) doSigning(ctx context.Context, keyModel *keydriver.KeyModel, data []byte, opts crypto.SignerOpts, signFunc func(crypto.MessageSigner, []byte, crypto.SignerOpts) ([]byte, error)) (*keydriver.SignResult, error) {
	privBytes, err := getPrivateKeyBytes(ctx, keyModel)
	if err != nil {
		return nil, err
	}

	signer, err := mustSigner(ctx, privBytes)
	if err != nil {
		return nil, err
	}

	sig, err := signFunc(signer, data, opts)
	if err != nil {
		return nil, ErrSoftDBKMSOperationFailed.Wrapf(ctx, err, "sign")
	}

	return &keydriver.SignResult{Signature: sig}, nil
}

func (p *Plugin) Decrypt(ctx context.Context, keyModel *keydriver.KeyModel, _ *kscPB.KeyStorageConfig, req *keydriver.DecryptRequest, _ string) (*keydriver.DecryptResult, error) {
	privBytes, err := getPrivateKeyBytes(ctx, keyModel)
	if err != nil {
		return nil, err
	}

	decrypter, err := mustDecrypter(ctx, privBytes)
	if err != nil {
		return nil, err
	}

	plaintext, err := decrypter.Decrypt(rand.Reader, req.Ciphertext, req.Opts)
	if err != nil {
		return nil, ErrSoftDBKMSOperationFailed.Wrapf(ctx, err, "decrypt")
	}

	return &keydriver.DecryptResult{Plaintext: plaintext}, nil
}

func (p *Plugin) ValidateActivation(ctx context.Context, config *kscPB.KeyStorageConfig, activationCode string) error {
	return verifyStoredActivationHash(ctx, config, activationCode)
}

// Works as a pseudo activation mechanism for local db kms
func verifyStoredActivationHash(ctx context.Context, config *kscPB.KeyStorageConfig, activationCode string) error {
	if config == nil || !config.VerifyActivation {
		return nil
	}
	if valid, err := password.VerifyPassword(activationCode, config.ActivationCodeToVerify); !valid || err != nil {
		return keystorageconfig.ErrKeyStorageConfigActivationCodeInvalid.New(ctx, "invalid activation code")
	}
	return nil
}

func getPrivateKeyBytes(ctx context.Context, keyModel *keydriver.KeyModel) ([]byte, error) {
	if keyModel == nil || keyModel.KeyInfo == nil || keyModel.KeyInfo.KeyConfigData == nil {
		return nil, ErrSoftDBKMSKeyInvalid.New(ctx, "missing softdbkms key storage key config")
	}

	msg, err := keyModel.KeyInfo.KeyConfigData.UnmarshalNew()
	if err != nil {
		return nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "unmarshal key storage key config")
	}

	keyDataBytes, err := keyDataBytesFromMessage(ctx, msg)
	if err != nil {
		return nil, err
	}
	if len(keyDataBytes) == 0 {
		return nil, ErrSoftDBKMSKeyInvalid.New(ctx, "private key bytes are empty in key storage key config")
	}

	return keyDataBytes, nil
}

func (p *Plugin) buildKeyPair(ctx context.Context, keyInput *keyPB.Key) (crypto.PublicKey, crypto.PrivateKey, error) {
	// no config => generate; KeyType is required.
	if keyInput.KeyConfigData == nil {
		if keyInput.KeyType == keyPB.KeyType_KEY_TYPE_UNSPECIFIED {
			return nil, nil, ErrSoftDBKMSKeyInvalid.New(ctx, "key type is required")
		}
		pub, priv, err := localhelpers.GenerateKeyPair(keyInput.GetKeyType())
		if err != nil {
			return nil, nil, ErrSoftDBKMSOperationFailed.Wrapf(ctx, err, "generate key pair")
		}
		return pub, priv, nil
	}

	msg, err := keyInput.KeyConfigData.UnmarshalNew()
	if err != nil {
		return nil, nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "unmarshal key storage key config")
	}

	switch m := msg.(type) {
	case *softdbkmspb.ImportKeyPluginRequest:
		priv, _, err := helpers.ParseAndNormalizePrivateKeyToPKCS8PEM(m.KeyDataBytes, m.Password)
		if err != nil {
			return nil, nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "normalize private key")
		}

		signer, ok := priv.(crypto.Signer)
		if !ok {
			return nil, nil, ErrSoftDBKMSKeyStateInvalid.New(ctx, "private key does not support signing")
		}

		// Infer key type from the imported private key.
		inferred, err := localhelpers.DetermineKeyType(priv)
		if err != nil {
			return nil, nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "infer key type")
		}
		keyInput.KeyType = inferred

		return signer.Public(), priv, nil
	case *softdbkmspb.SoftDBKMSKeyInfo:
		priv, err := helpers.UnmarshalPrivateKey(m.KeyDataBytes)
		if err != nil {
			return nil, nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "parse private key")
		}

		signer, ok := priv.(crypto.Signer)
		if !ok {
			return nil, nil, ErrSoftDBKMSKeyStateInvalid.New(ctx, "private key does not support signing")
		}

		// Infer key type from the imported private key.
		inferred, err := localhelpers.DetermineKeyType(priv)
		if err != nil {
			return nil, nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "infer key type")
		}
		keyInput.KeyType = inferred

		return signer.Public(), priv, nil

	default:
		return nil, nil, ErrSoftDBKMSKeyInvalid.Errorf(ctx, "unsupported key storage key config type: %T", msg)
	}
}

func keyDataBytesFromMessage(ctx context.Context, msg any) ([]byte, error) {
	switch m := msg.(type) {
	case *softdbkmspb.SoftDBKMSKeyInfo:
		return m.KeyDataBytes, nil
	case *softdbkmspb.ImportKeyPluginRequest:
		// Legacy compatibility: older records may still store import payloads.
		return m.KeyDataBytes, nil
	default:
		return nil, ErrSoftDBKMSKeyInvalid.Errorf(ctx, "unsupported key storage key config type: %T", msg)
	}
}

func mustSigner(ctx context.Context, privKeyBytes []byte) (crypto.MessageSigner, error) {
	priv, err := helpers.UnmarshalPrivateKey(privKeyBytes)
	if err != nil {
		return nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "unmarshal private key")
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, ErrSoftDBKMSKeyStateInvalid.New(ctx, "private key does not support signing")
	}
	return &extSigner.ExtendedSigner{Signer: signer}, nil
}

func mustDecrypter(ctx context.Context, privKeyBytes []byte) (crypto.Decrypter, error) {
	priv, err := helpers.UnmarshalPrivateKey(privKeyBytes)
	if err != nil {
		return nil, ErrSoftDBKMSKeyInvalid.Wrapf(ctx, err, "unmarshal private key")
	}
	decrypter, ok := priv.(crypto.Decrypter)
	if !ok {
		return nil, ErrSoftDBKMSKeyStateInvalid.New(ctx, "private key does not support decryption")
	}
	return decrypter, nil
}
