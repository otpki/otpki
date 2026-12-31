package local

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	x509PB "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509Provider "github.com/otpki/otpki/plugins/certificateauthority/x509"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func testCertificate(t *testing.T, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func testChain(t *testing.T, key *ecdsa.PrivateKey) []*caPB.CertificateAuthorityArtifact {
	t.Helper()
	cert := testCertificate(t, key)
	return []*caPB.CertificateAuthorityArtifact{{Format: "x509-der", Data: cert.Raw}}
}

func TestBuildKeystorePKCS12(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyData, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	keystore, err := buildKeystore(t.Context(), enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12, keyData, testChain(t, key), "secret")
	require.NoError(t, err)
	assert.Equal(t, "pkcs12", keystore.Format)

	parsedKey, parsedCert, issuers, err := pkcs12.DecodeChain(keystore.Data, "secret")
	require.NoError(t, err)
	require.NotNil(t, parsedKey)
	require.NotNil(t, parsedCert)
	assert.Empty(t, issuers)
	privateKey, privateKeyOK := parsedKey.(*ecdsa.PrivateKey)
	if !privateKeyOK {
		t.Fatal("expected *ecdsa.PrivateKey")
	}
	assert.True(t, key.Equal(privateKey), "keystore must preserve the complete private key")
}

func TestBuildKeystorePEM(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyData, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	// Unencrypted PEM: private key block followed by the certificate chain.
	keystore, err := buildKeystore(t.Context(), enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PEM, keyData, testChain(t, key), "")
	require.NoError(t, err)
	assert.Equal(t, "pem", keystore.Format)

	block, rest := pem.Decode(keystore.Data)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	privateKey, privateKeyOK := parsedKey.(*ecdsa.PrivateKey)
	if !privateKeyOK {
		t.Fatal("expected *ecdsa.PrivateKey")
	}
	assert.True(t, key.Equal(privateKey), "keystore must preserve the complete private key")

	certBlock, _ := pem.Decode(rest)
	require.NotNil(t, certBlock)
	assert.Equal(t, "CERTIFICATE", certBlock.Type)

	// Encrypted PEM when a keystore password is provided.
	keystore, err = buildKeystore(t.Context(), enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PEM, keyData, testChain(t, key), "secret")
	require.NoError(t, err)
	block, _ = pem.Decode(keystore.Data)
	require.NotNil(t, block)
	assert.Equal(t, "ENCRYPTED PRIVATE KEY", block.Type)
}

func TestBuildKeystoreRequiresCertificateForPKCS12(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyData, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	_, err = buildKeystore(t.Context(), enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PKCS12, keyData, nil, "secret")
	assert.Error(t, err)

	// PEM tolerates a missing chain — it is just a key download.
	keystore, err := buildKeystore(t.Context(), enrollPB.KeystoreFormat_KEYSTORE_FORMAT_PEM, keyData, nil, "")
	require.NoError(t, err)
	assert.Equal(t, "pem", keystore.Format)
}

type providerWithoutServerKeygen struct{ sdk.Provider }

func TestGenerateServerKeyUsesProvider(t *testing.T) {
	provider, err := x509Provider.NewProvider()
	require.NoError(t, err)
	config, err := anypb.New(&x509v1.EndEntityConfig{SubjectDnAttributes: []*x509PB.SubjectDNAttribute{
		{AttributeType: x509PB.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, AttributeValue: "generated-device"},
	}})
	require.NoError(t, err)
	for _, tc := range []struct {
		name      string
		provider  sdk.Provider
		wantError string
	}{
		{name: "supported", provider: provider},
		{name: "unsupported", provider: &providerWithoutServerKeygen{Provider: provider}, wantError: "does not support server key generation"},
		{name: "missing", wantError: "is not available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service := &Service{providers: map[sdk.ID]sdk.Provider{}}
			if tc.provider != nil {
				service.providers[x509Provider.ID] = tc.provider
			}
			signer, artifact, err := service.generateServerKey(t.Context(), &enroller.EnrollRequest{
				Enrollment: &enrollPB.EnrollmentRequest{ServerKeyGeneration: &enrollPB.ServerKeyGeneration{}},
			}, &enrollmentTarget{}, &eePB.EndEntity{ProviderId: string(x509Provider.ID), ProviderConfig: config})
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				require.Nil(t, signer)
				require.Nil(t, artifact)
				return
			}
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(artifact.Data)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			require.Equal(t, "generated-device", csr.Subject.CommonName)
			publicDER, err := x509.MarshalPKIXPublicKey(signer.Public())
			require.NoError(t, err)
			require.Equal(t, publicDER, csr.RawSubjectPublicKeyInfo)
		})
	}
}
