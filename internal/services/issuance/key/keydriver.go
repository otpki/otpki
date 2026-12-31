package key

import (
	"context"
	"crypto"
	"errors"
	"io"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oopsie"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"google.golang.org/protobuf/types/known/anypb"
)

const keydriverDomain = "issuance.keydriver"

type PluginKey struct {
	ctx              context.Context //nolint:containedctx // Crypto interfaces lack a context parameter; keep each adapter bound to its caller's authority and cancellation.
	plugin           keydriver.Plugin
	keyModel         *keydriver.KeyModel
	keyStorageConfig *kscPB.KeyStorageConfig
	pubKey           crypto.PublicKey
	activationCode   string
	onActivationLost func(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig, opErr error)
}

func NewPluginKey(ctx context.Context, plugin keydriver.Plugin, keyModel *keydriver.KeyModel, keyStorageConfig *kscPB.KeyStorageConfig, activationCode string, onActivationLost func(ctx context.Context, keyStorageConfig *kscPB.KeyStorageConfig, opErr error)) (*PluginKey, error) {
	pubKey, err := helpers.UnmarshalPublicKey(keyModel.PublicKey)
	if err != nil {
		return nil, err
	}
	return &PluginKey{
		ctx:              ctx,
		plugin:           plugin,
		keyModel:         keyModel,
		keyStorageConfig: keyStorageConfig,
		pubKey:           pubKey,
		activationCode:   activationCode,
		onActivationLost: onActivationLost,
	}, nil
}

func (p *PluginKey) reportActivationLoss(err error) {
	if p.onActivationLost == nil || !errors.Is(err, keydriver.ErrActivationLost) {
		return
	}
	p.onActivationLost(p.ctx, p.keyStorageConfig, err)
}

func (p *PluginKey) ID() uuid.UUID          { return p.keyModel.KeyInfo.GetIdUUID() }
func (p *PluginKey) Name() string           { return p.keyModel.KeyInfo.Name }
func (p *PluginKey) Description() string    { return p.keyModel.KeyInfo.Description }
func (p *PluginKey) KeyType() keyPB.KeyType { return p.keyModel.KeyInfo.KeyType }
func (p *PluginKey) KeyDriverType() string {
	return p.keyModel.KeyInfo.KeyDriverType
}

func (p *PluginKey) KeyStorageConfigID() uuid.UUID {
	return p.keyModel.KeyInfo.GetKeyStorageConfigIdUUID()
}

func (p *PluginKey) KeyConfigData() *anypb.Any {
	if p.keyStorageConfig != nil && p.keyStorageConfig.CryptoKeyId != nil {
		return nil
	}
	return p.keyModel.KeyInfo.KeyConfigData
}
func (p *PluginKey) PublicKeyPEM() string     { return string(p.keyModel.PublicKey) }
func (p *PluginKey) Public() crypto.PublicKey { return p.pubKey }

func (p *PluginKey) GetSigner() (crypto.MessageSigner, bool) {
	return p, true // since we implement signer, return ourselves. if the plugin cannot sign, we will error at sign time
}

func (p *PluginKey) GetDecrypter() (crypto.Decrypter, bool) {
	return p, true // since we implement decrypter, return ourselves. if the plugin cannot decrypt, we will error at sign time
}

func (p *PluginKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	resp, err := p.plugin.Sign(p.ctx, p.keyModel, p.keyStorageConfig, &keydriver.SignRequest{
		Digest: digest,
		Opts:   opts,
	}, p.activationCode)
	if err != nil {
		p.reportActivationLoss(err)
		return nil, err
	}
	if resp == nil {
		return nil, oopsie.Code(connect.CodeInternal).Public("key driver operation failed").In(keydriverDomain).From(p.ctx).New("plugin sign response is nil")
	}
	return resp.Signature, nil
}

func (p *PluginKey) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	resp, err := p.plugin.SignMessage(p.ctx, p.keyModel, p.keyStorageConfig, &keydriver.SignMessageRequest{
		Message: msg,
		Opts:    opts,
	}, p.activationCode)
	if err != nil {
		p.reportActivationLoss(err)
		return nil, err
	}
	if resp == nil {
		return nil, oopsie.Code(connect.CodeInternal).Public("key driver operation failed").In(keydriverDomain).From(p.ctx).New("plugin sign response is nil")
	}
	return resp.Signature, nil
}

func (p *PluginKey) Decrypt(_ io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	resp, err := p.plugin.Decrypt(p.ctx, p.keyModel, p.keyStorageConfig, &keydriver.DecryptRequest{
		Ciphertext: msg,
		Opts:       opts,
	}, p.activationCode)
	if err != nil {
		p.reportActivationLoss(err)
		return nil, err
	}
	if resp == nil {
		return nil, oopsie.Code(connect.CodeInternal).Public("key driver operation failed").In(keydriverDomain).From(p.ctx).New("plugin decrypt response is nil")
	}
	return resp.Plaintext, nil
}
