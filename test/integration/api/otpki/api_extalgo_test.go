package otpki_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/iogo/crypto/x509"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func caWithSigAlgo(t *testing.T, sig x509pb.SignatureAlgorithm) *anypb.Any {
	t.Helper()
	cfg := &x509v1.AuthorityConfig{
		SubjectDnAttributes: []*x509pb.SubjectDNAttribute{
			{
				AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME,
				AttributeValue: "Test Root CA",
			},
		},
		SignatureAlgorithm: sig,
		CrlValidityPeriod:  durationpb.New(time.Hour),
	}
	cfgAny, err := anypb.New(cfg)
	require.NoError(t, err)
	return cfgAny
}

func TestCaWithShakeAlgos(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		testCases := []struct {
			keyType keyPB.KeyType
			sigAlgo x509pb.SignatureAlgorithm
		}{
			{keyPB.KeyType_KEY_TYPE_RSA_2048, x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHA256_WITH_RSA},
			{keyPB.KeyType_KEY_TYPE_RSA_2048, x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHAKE128_WITH_RSA_PSS},
			{keyPB.KeyType_KEY_TYPE_RSA_2048, x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_SHAKE256_WITH_RSA_PSS},
			{keyPB.KeyType_KEY_TYPE_ECDSA_P256, x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHAKE128},
			{keyPB.KeyType_KEY_TYPE_ECDSA_P256, x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHAKE256},
			{keyPB.KeyType_KEY_TYPE_ECDSA_ANSIP224R1, x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHAKE256},
		}
		resp := cmn.KeyConfigCreateSimple(t, client)
		keyStoreID := resp.Id

		for _, tc := range testCases {
			t.Run(fmt.Sprintf("TestCAwith Key:%s Algo:%s", tc.keyType, tc.sigAlgo), func(t *testing.T) {
				t.Parallel()
				cfg := cmn.X509CertificateProfileConfig(certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA)
				cfg.SignatureAlgorithm = tc.sigAlgo
				cfgAny, err := anypb.New(cfg)
				require.NoError(t, err)
				rootCertProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
					Name:             "rootcaprof" + uuid.NewString()[:8],
					Description:      "A root certificate profile for testing purposes.",
					Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
					ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
					ProviderId:       "x509",
					ProviderConfig:   cfgAny,
				})
				keyResp := cmn.KeyCreateSimple(t, client, keyStoreID, tc.keyType)
				caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
					Name:                 "CA" + uuid.NewString()[:8],
					Description:          "A root certificate authority for testing purposes.",
					KeyId:                &keyResp.Id,
					Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
					CertificateProfileId: rootCertProfID.String(),
					ProviderId:           "x509",
					ProviderConfig:       caWithSigAlgo(t, tc.sigAlgo),
				})
				// Test expected signature algo matches
				algoEnumVal, err := converters.ConvertProtoToSignatureAlgorithm(tc.sigAlgo)
				require.NoError(t, err)
				// Test CRL sigalgo
				waitForTaskGenCrl(t, client, caID)
				baseCrl := cmn.GenCrlAndParse(t, client, false, caID)
				assert.NotEmpty(t, baseCrl.Raw)
				assert.Equal(t, baseCrl.SignatureAlgorithm, algoEnumVal)
				// Test CA cert sigalgo
				resp := cmn.GetCACerts(t, client, caID)
				chainPb := resp.GetCertificateAuthority().CertificateChain
				for _, certPb := range chainPb {
					cert, err := x509.ParseCertificate(certPb.Data)
					require.NoError(t, err)
					t.Logf("%s, %s", algoEnumVal, cert.SignatureAlgorithm)
					assert.Equal(t, algoEnumVal, cert.SignatureAlgorithm)
				}
				cmn.CADelete(t, client, caID)
			})
		}
	})
}
