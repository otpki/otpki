package x509

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/pkiutil"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509PB "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/localhelpers"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestIssueMLKEMCertificate(t *testing.T) {
	key768, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	key1024, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	for _, tc := range []struct {
		name    string
		private crypto.Decapsulator
		keyType keyPB.KeyType
	}{
		{"ML-KEM-768", key768, keyPB.KeyType_KEY_TYPE_MLKEM_768},
		{"ML-KEM-1024", key1024, keyPB.KeyType_KEY_TYPE_MLKEM_1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRequestIssuanceFixture(t)
			config := &x509v1.CertificateProfileConfig{}
			require.NoError(t, fixture.profile.ProviderConfig.UnmarshalTo(config))
			config.KeyUsages = []x509PB.KeyUsage{x509PB.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT}
			config.UseExtendedKeyUsage = false
			config.AvailableKeyTypes = []keyPB.KeyType{tc.keyType}
			packed, err := anypb.New(config)
			require.NoError(t, err)
			fixture.profile.ProviderConfig = packed
			public, private := tc.private.Encapsulator(), tc.private
			for _, key := range []any{public, private} {
				keyType, err := localhelpers.DetermineKeyType(key)
				require.NoError(t, err)
				require.Equal(t, tc.keyType, keyType)
			}
			require.False(t, allowedKeyType(public, []keyPB.KeyType{keyPB.KeyType_KEY_TYPE_MLDSA_65}))
			spki, err := pkiutil.SubjectPublicKeyInfoFromPublicKey(public)
			require.NoError(t, err)
			subject, err := asn1.Marshal(pkix.Name{CommonName: "KEM device"}.ToRDNSequence())
			require.NoError(t, err)
			pop, err := crmf.BuildSubsequentPOP(crmf.EncryptedCertificate)
			require.NoError(t, err)
			der, err := crmf.MarshalCertReqMessages(crmf.CertReqMessages{{CertReq: crmf.CertRequest{CertTemplate: crmf.CertTemplate{Subject: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: subject}, PublicKey: spki}}, Popo: pop}})
			require.NoError(t, err)
			certificate := fixture.issue(t, &caPB.CertificateAuthorityArtifact{Format: FormatRequestCRMFDER, Data: der})
			parsed, err := x509.ParseCertificate(certificate.CertificateChain[0].Data)
			require.NoError(t, err)
			actual, ok := parsed.PublicKey.(crypto.Encapsulator)
			require.True(t, ok)
			require.True(t, bytes.Equal(public.Bytes(), actual.Bytes()))
			require.Equal(t, x509.KeyUsageKeyEncipherment, parsed.KeyUsage)
			require.NoError(t, parsed.CheckSignatureFrom(fixture.root))
		})
	}
}
