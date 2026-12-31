package otpki_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func customCAForIssuerURITest(t *testing.T, client *api.Client, uriTemplate string) (caID, caKeyID, rootCertProfID uuid.UUID) {
	t.Helper()
	caKeyID = cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)
	rootCertProfID = cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
		Name:             "Testing Root Certificate Profile",
		Description:      "A root certificate profile for testing purposes.",
		Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
	})

	caProviderConfig := cmn.X509AuthorityConfigAny("Test Root CA", 30*time.Minute)
	caCfg := &x509v1.AuthorityConfig{}
	if err := caProviderConfig.UnmarshalTo(caCfg); err != nil {
		t.Fatal(err)
	}
	caCfg.IssuerUris = []string{uriTemplate}

	caProviderConfigAny, err := anypb.New(caCfg)
	require.NoError(t, err)

	caID = cmn.CACreate(t, client, &caPB.CertificateAuthority{
		Name:                 "Test Root CA",
		Description:          "A root certificate authority for testing purposes.",
		KeyId:                new(caKeyID.String()),
		Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
		CertificateProfileId: rootCertProfID.String(),
		ProviderId:           "x509",
		ProviderConfig:       caProviderConfigAny,
	})
	return
}

func TestIssuerUri(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		issuerURITemplate := client.BaseURLStr + "{{.VSpath}}" // Note: only issuerUris's with this template string will serve via the VS
		caID, _, _ := customCAForIssuerURITest(t, client, issuerURITemplate)

		// Profiles
		caProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "DELTA CRL PROFILE TEST CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})

		profProviderConfigAny := cmn.X509CertificateProfileConfigAny(certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY)
		profCfg := &x509v1.CertificateProfileConfig{}
		if err := profProviderConfigAny.UnmarshalTo(profCfg); err != nil {
			t.Fatal(err)
		}
		profCfg.UseCaDefinedIssuerUri = true
		profCfg.UseAuthorityInformationAccess = true

		profProviderConfigAny, err := anypb.New(profCfg)
		require.NoError(t, err)

		caProfile := &certProfilePB.CertificateProfile{
			Id:             caProfileID.String(),
			ProviderConfig: profProviderConfigAny,
		}
		cmn.CertProfilePartialUpdate(t, client, caProfileID, caProfile)

		// Create Key
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "ISSUER URI PROFILE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(caProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		}).String()
		enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eeProfileID,
			CertificateProfileId:   caProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		cert1, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)
		// Verify presence and value of issuer uri conforms to expectations
		require.True(t, len(cert1.IssuingCertificateURL) > 0)
		parsed, err := url.Parse(cert1.IssuingCertificateURL[0])
		require.NoError(t, err)
		// Use issueruri to fetch CA Cert from VS
		resp, data := client.Get(t, parsed.Path)
		assert.Equal(t, resp.StatusCode, 200)
		parsedCert, err := x509.ParseCertificate(data)
		require.NoError(t, err)
		assert.NotNil(t, parsedCert)
	})
}
