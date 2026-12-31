package softdbkms_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	stdx509 "crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"github.com/otpki/otpki/plugins/keydriver/softdbkms"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/pemutil"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/otpki/otpki-pkg/helpers"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	softdbkmspb "github.com/otpki/otpki/plugins/keydriver/softdbkms/gen/otpki/public/plugin/key_driver/softdbkms/v1"
)

func TestPlugin_CreateKey_Generate(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyType: keyPB.KeyType_KEY_TYPE_RSA_2048}
	createResp, err := p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.NoError(t, err)
	model := createResp.Key
	require.NotNil(t, model)
	require.NotEmpty(t, model.PublicKey)
	require.NotNil(t, model.KeyInfo.KeyConfigData)

	var keyData softdbkmspb.SoftDBKMSKeyInfo
	require.NoError(t, model.KeyInfo.KeyConfigData.UnmarshalTo(&keyData))
	require.NotEmpty(t, keyData.KeyDataBytes)

	pub, err := helpers.UnmarshalPublicKey(model.PublicKey)
	require.NoError(t, err)
	_, ok := pub.(*rsa.PublicKey)
	require.True(t, ok)
}

func TestPlugin_CreateKey_Generate_UnspecifiedKeyType_Errors(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	keyIn := &keyPB.Key{} // KeyType unspecified
	_, err = p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "key type is required")
}

func TestPlugin_ImportKey_PKCS8(t *testing.T) {
	t.Parallel()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pemMaterial, err := helpers.MarshalPrivateKey(priv)
	require.NoError(t, err)
	derMaterial, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	tests := []struct {
		name     string
		format   string
		material []byte
	}{
		{name: "PEM", format: "pkcs8-pem", material: pemMaterial},
		{name: "DER", format: "pkcs8-der", material: derMaterial},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := softdbkms.NewPlugin()
			require.NoError(t, err)
			keyIn := &keyPB.Key{Name: "imported"}

			result, err := p.ImportKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, &keydriver.ImportKeyRequest{
				Format:   tt.format,
				Material: tt.material,
			}, "")
			require.NoError(t, err)
			require.NotNil(t, result)
			require.NotNil(t, result.Key)
			require.Nil(t, keyIn.KeyConfigData)
			require.Equal(t, keyPB.KeyType_KEY_TYPE_RSA_2048, result.Key.KeyInfo.KeyType)
			require.NotEmpty(t, result.Key.PublicKey)

			var keyData softdbkmspb.SoftDBKMSKeyInfo
			require.NoError(t, result.Key.KeyInfo.KeyConfigData.UnmarshalTo(&keyData))
			require.Contains(t, string(keyData.KeyDataBytes), "BEGIN PRIVATE KEY")
			parsed, err := helpers.UnmarshalPrivateKey(keyData.KeyDataBytes)
			require.NoError(t, err)
			privateKey, privateKeyOK := parsed.(*rsa.PrivateKey)
			if !privateKeyOK {
				t.Fatal("expected *rsa.PrivateKey")
			}
			require.Equal(t, priv.PublicKey, privateKey.PublicKey)
		})
	}
}

func TestPlugin_ImportKey_EncryptedPKCS8DER(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	encryptedBlock, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, der, []byte("secret"), stdx509.PEMCipherAES256)
	require.NoError(t, err)

	result, err := p.ImportKey(t.Context(), &keyPB.Key{}, &kscPB.KeyStorageConfig{}, &keydriver.ImportKeyRequest{
		Format:   "pkcs8-der",
		Material: encryptedBlock.Bytes,
		Password: "secret",
	}, "")
	require.NoError(t, err)
	var keyData softdbkmspb.SoftDBKMSKeyInfo
	require.NoError(t, result.Key.KeyInfo.KeyConfigData.UnmarshalTo(&keyData))
	require.Contains(t, string(keyData.KeyDataBytes), "BEGIN PRIVATE KEY")
	require.NotContains(t, string(keyData.KeyDataBytes), "ENCRYPTED PRIVATE KEY")
}

func TestPlugin_CreateKey_Import(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	privBytes, err := helpers.MarshalPrivateKey(priv)
	require.NoError(t, err)

	importReqAny, err := anypb.New(&softdbkmspb.ImportKeyPluginRequest{
		KeyDataBytes: privBytes,
		Password:     "secret",
	})
	require.NoError(t, err)

	// KeyType is NOT set; plugin should infer it from the imported key.
	keyIn := &keyPB.Key{KeyConfigData: importReqAny}
	createResp, err := p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.NoError(t, err)
	model := createResp.Key
	require.NotNil(t, model)
	require.NotEmpty(t, model.PublicKey)
	require.NotNil(t, model.KeyInfo.KeyConfigData)
	var keyData softdbkmspb.SoftDBKMSKeyInfo
	require.NoError(t, model.KeyInfo.KeyConfigData.UnmarshalTo(&keyData))
	require.NotEmpty(t, keyData.KeyDataBytes)
	require.Contains(t, string(keyData.KeyDataBytes), "BEGIN PRIVATE KEY")
	require.Equal(t, keyPB.KeyType_KEY_TYPE_RSA_2048, model.KeyInfo.KeyType)
}

func TestPlugin_CreateKey_Import_EncryptedPKCS8(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	encryptedBlock, err := pemutil.EncryptPKCS8PrivateKey(
		rand.Reader,
		privDER,
		[]byte("secret"),
		stdx509.PEMCipherAES256,
	)
	require.NoError(t, err)

	importReqAny, err := anypb.New(&softdbkmspb.ImportKeyPluginRequest{
		KeyDataBytes: pem.EncodeToMemory(encryptedBlock),
		Password:     "secret",
	})
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyConfigData: importReqAny}
	createResp, err := p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.NoError(t, err)
	model := createResp.Key

	var keyData softdbkmspb.SoftDBKMSKeyInfo
	require.NoError(t, model.KeyInfo.KeyConfigData.UnmarshalTo(&keyData))
	require.Contains(t, string(keyData.KeyDataBytes), "BEGIN PRIVATE KEY")
	require.NotContains(t, string(keyData.KeyDataBytes), "ENCRYPTED PRIVATE KEY")
	require.Equal(t, keyPB.KeyType_KEY_TYPE_RSA_2048, model.KeyInfo.KeyType)
}

func TestPlugin_CreateKey_Import_WrongPassword(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	encryptedBlock, err := pemutil.EncryptPKCS8PrivateKey(
		rand.Reader,
		privDER,
		[]byte("secret"),
		stdx509.PEMCipherAES256,
	)
	require.NoError(t, err)

	importReqAny, err := anypb.New(&softdbkmspb.ImportKeyPluginRequest{
		KeyDataBytes: pem.EncodeToMemory(encryptedBlock),
		Password:     "wrong",
	})
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyConfigData: importReqAny}
	_, err = p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.Error(t, err)
}

func TestPlugin_CreateKey_UnsupportedKeyConfigType(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	anyCfg, err := anypb.New(wrapperspb.String("nope"))
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyType: keyPB.KeyType_KEY_TYPE_RSA_2048, KeyConfigData: anyCfg}
	_, err = p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.Error(t, err)
}

func TestPlugin_Sign_RSA(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyType: keyPB.KeyType_KEY_TYPE_RSA_2048}
	createResp, err := p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.NoError(t, err)
	model := createResp.Key

	msg := []byte("hello")
	digestArr := sha256.Sum256(msg)
	resp, err := p.Sign(t.Context(), model, &kscPB.KeyStorageConfig{}, &keydriver.SignRequest{
		Digest: digestArr[:],
		Opts:   crypto.SHA256,
	}, "")
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotEmpty(t, resp.Signature)

	pubAny, err := helpers.UnmarshalPublicKey(model.PublicKey)
	require.NoError(t, err)
	pub, pubOK := pubAny.(*rsa.PublicKey)
	if !pubOK {
		t.Fatal("expected *rsa.PublicKey")
	}

	err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digestArr[:], resp.Signature)
	require.NoError(t, err)

	// SignMessage and verify
	resp, err = p.SignMessage(t.Context(), model, &kscPB.KeyStorageConfig{}, &keydriver.SignMessageRequest{
		Message: msg,
		Opts:    crypto.SHA256,
	}, "")
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotEmpty(t, resp.Signature)

	err = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digestArr[:], resp.Signature)
	require.NoError(t, err)
}

func TestPlugin_Sign_RSAPSS(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyType: keyPB.KeyType_KEY_TYPE_RSA_2048}
	createResp, err := p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.NoError(t, err)
	model := createResp.Key

	opts := &rsa.PSSOptions{Hash: crypto.SHA256}
	msg := []byte("hello")
	digestArr := sha256.Sum256(msg)
	resp, err := p.Sign(t.Context(), model, &kscPB.KeyStorageConfig{}, &keydriver.SignRequest{
		Digest: digestArr[:],
		Opts:   opts,
	}, "")
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotEmpty(t, resp.Signature)

	pubAny, err := helpers.UnmarshalPublicKey(model.PublicKey)
	require.NoError(t, err)
	pub, pubOK := pubAny.(*rsa.PublicKey)
	if !pubOK {
		t.Fatal("expected *rsa.PublicKey")
	}

	err = rsa.VerifyPSS(pub, crypto.SHA256, digestArr[:], resp.Signature, opts)
	require.NoError(t, err)

	// SignMessage and verify
	resp, err = p.SignMessage(t.Context(), model, &kscPB.KeyStorageConfig{}, &keydriver.SignMessageRequest{
		Message: msg,
		Opts:    opts,
	}, "")
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.NotEmpty(t, resp.Signature)

	err = rsa.VerifyPSS(pub, crypto.SHA256, digestArr[:], resp.Signature, opts)
	require.NoError(t, err)
}

func TestPlugin_Decrypt_RSA_OAEP(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	keyIn := &keyPB.Key{KeyType: keyPB.KeyType_KEY_TYPE_RSA_2048}
	createResp, err := p.CreateKey(t.Context(), keyIn, &kscPB.KeyStorageConfig{}, "")
	require.NoError(t, err)
	model := createResp.Key

	pubAny, err := helpers.UnmarshalPublicKey(model.PublicKey)
	require.NoError(t, err)
	pub, pubOK := pubAny.(*rsa.PublicKey)
	if !pubOK {
		t.Fatal("expected *rsa.PublicKey")
	}

	plaintext := []byte("secret")
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plaintext, nil)
	require.NoError(t, err)

	resp, err := p.Decrypt(t.Context(), model, &kscPB.KeyStorageConfig{}, &keydriver.DecryptRequest{
		Ciphertext: ciphertext,
		Opts:       &rsa.OAEPOptions{Hash: crypto.SHA256},
	}, "")
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, plaintext, resp.Plaintext)
}

func TestPlugin_Sign_InvalidPrivateKeyBytes(t *testing.T) {
	t.Parallel()
	p, err := softdbkms.NewPlugin()
	require.NoError(t, err)

	invalidAny, err := anypb.New(&softdbkmspb.SoftDBKMSKeyInfo{KeyDataBytes: []byte("bad")})
	require.NoError(t, err)
	model := &keydriver.KeyModel{
		KeyInfo: &keyPB.Key{
			KeyType:       keyPB.KeyType_KEY_TYPE_RSA_2048,
			KeyConfigData: invalidAny,
		},
	}
	_, err = p.Sign(t.Context(), model, &kscPB.KeyStorageConfig{}, &keydriver.SignRequest{Digest: []byte{1, 2, 3}}, "")
	require.Error(t, err)
}
