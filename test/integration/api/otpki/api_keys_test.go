package otpki_test

import (
	"slices"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	profilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	keyv1 "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestCreateKeysAll(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()

		// The signature algorithm stays unspecified so the provider derives it
		// from each CA key type under test.
		profCfg := cmn.X509CertificateProfileConfig(profilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA)
		profCfg.SignatureAlgorithm = x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
		profCfgAny, err := anypb.New(profCfg)
		require.NoError(t, err)
		rootCertProfID := cmn.CertProfileCreate(t, client, &profilePB.CertificateProfile{
			Name:             "Testing Root Certificate Profile",
			Description:      "A root certificate profile for testing purposes.",
			Purpose:          profilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
			ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
			ProviderConfig:   profCfgAny,
		})

		kms := cmn.KeyConfigCreateSimple(t, client)

		skip := []keyv1.KeyType{
			keyv1.KeyType_KEY_TYPE_UNSPECIFIED,
		}
		for k, v := range keyv1.KeyType_name {
			keyType := keyv1.KeyType(k)
			if slices.Contains(skip, keyType) {
				t.Logf("Skipping key %s", v)
				continue
			}
			t.Logf("Creating key %s", v)
			resp, ok := cmn.KeyCreateSimpleOrUnsupported(t, client, kms.Id, keyType)
			if !ok {
				continue
			}
			t.Logf("Creating self-signed CA cert with key %s", v)
			caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
				Name:                 "SelfsignRoot with key" + v,
				Description:          "A root certificate authority for testing purposes.",
				KeyId:                new(resp.GetId()),
				Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
				CertificateProfileId: rootCertProfID.String(),
				ProviderId:           "x509",
				ProviderConfig:       cmn.X509AuthorityConfigAny("Test Root CA", 30*time.Minute),
			})
			certs := cmn.GetCACerts(t, client, caID)
			chain := certs.GetCertificateAuthority().GetCertificateChain()
			require.True(t, len(chain) > 0)
			cert, err := x509.ParseCertificate(chain[0].GetData())
			require.NoError(t, err)
			t.Logf("Generated self signed cert with key %s cert showing algo %s", v, cert.PublicKeyAlgorithm)
		}
	})
}
