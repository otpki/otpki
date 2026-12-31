package otpki_test

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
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

func customCA(t *testing.T, client *api.Client, partMode x509v1.PartitionMode, numParts int64, cdpTemplate string) uuid.UUID {
	t.Helper()
	caKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_4096)
	rootCertProfID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
		Name:             "Testing Root Certificate Profile",
		Description:      "A root certificate profile for testing purposes.",
		Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ValidityDuration: durationpb.New(5 * 365 * 24 * time.Hour),
	})

	caProviderConfigAny := cmn.X509AuthorityConfigAny("Test Root CA", 30*time.Minute)
	caCfg := &x509v1.AuthorityConfig{}
	if err := caProviderConfigAny.UnmarshalTo(caCfg); err != nil {
		t.Fatal(err)
	}
	caCfg.CrlPartitionMode = partMode
	caCfg.NumCrlPartitions = numParts
	caCfg.CrlDistributionPointUris = []string{cdpTemplate}

	caProviderConfig, err := anypb.New(caCfg)
	require.NoError(t, err)

	caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
		Name:                 "Test Root CA",
		Description:          "A root certificate authority for testing purposes.",
		KeyId:                new(caKeyID.String()),
		Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
		CertificateProfileId: rootCertProfID.String(),
		ProviderId:           "x509",
		ProviderConfig:       caProviderConfig,
	})
	return caID
}

// Generate an initial empty CRL so tests can start before the scheduler's next check.
func waitForTaskGenCrl(t *testing.T, client *api.Client, caID uuid.UUID) {
	t.Helper()
	cmn.GenCrl(t, client, false, caID)
}

func buildEECertProfileWithCDP(t *testing.T, client *api.Client, caProfileID uuid.UUID) {
	t.Helper()
	profProviderConfigAny := cmn.X509CertificateProfileConfigAny(certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY)
	profCfg := &x509v1.CertificateProfileConfig{}
	if err := profProviderConfigAny.UnmarshalTo(profCfg); err != nil {
		t.Fatal(err)
	}
	profCfg.UseCaDefinedCdp = true
	profCfg.UseCaDefinedOcspUri = true
	profCfg.UseCaDefinedIssuerUri = true
	profCfg.UseCrlDistributionPoints = true

	profProviderConfig, err := anypb.New(profCfg)
	require.NoError(t, err)

	cmn.CertProfilePartialUpdate(t, client, caProfileID, &certProfilePB.CertificateProfile{
		Id:             caProfileID.String(),
		ProviderConfig: profProviderConfig,
	})
}

func TestCRLPartitionsFixed(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		maxPartitions := int64(5)
		cdpPrefix := "https://host.dom/crl/part/"
		caID := customCA(t, client, x509v1.PartitionMode_PARTITION_MODE_FIXED, maxPartitions, cdpPrefix+"{{.PartitionId}}")
		waitForTaskGenCrl(t, client, caID)

		caProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "DELTA CRL PROFILE TEST CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		buildEECertProfileWithCDP(t, client, caProfileID)

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "DELTA CRL PROFILE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(caProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		})
		eeProfileIDStr := eeProfileID.String()
		enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   caProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		cert1, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)

		// Verify presence and value of CDP conforms to expectations
		assert.True(t, len(cert1.CRLDistributionPoints) > 0)
		splits := strings.Split(cert1.CRLDistributionPoints[0], cdpPrefix)
		assert.True(t, len(splits) == 2)
		partIDFromCDP := splits[1]
		partNumber, err := strconv.Atoi(partIDFromCDP)
		require.NoError(t, err)
		assert.True(t, partNumber > 0 && partNumber <= int(maxPartitions), "Partition id when FIXED must be (0, numParts]")

		// Let us also verify the issued certificate record has the correct Partition identifier
		resp := cmn.GetCertificateByID(t, client, enrollResp.Certificate.GetId())
		assert.Equal(t, resp.Certificate.GetIssuanceMetadata().GetPartitionIdentifier(), partIDFromCDP)

		// Revoke cert
		cmn.RevokeEndEntityCertificate(t, client, enrollResp.EndEntity.GetIdUUID(), enrollResp.Certificate.GetIdUUID())

		// Create CRL to include previous revoked cert
		crlGenResp := cmn.GenCrl(t, client, false, caID)
		assert.True(t, len(crlGenResp.RevocationLists) == int(maxPartitions))

		// cert1 should only appear in the CRL with a matching partition ID
		for _, revList := range crlGenResp.RevocationLists {
			crl, err := x509.ParseRevocationList(revList.GetArtifact().GetData())
			require.NoError(t, err)
			assert.False(t, cmn.CheckDeltaOID(crl), "CRL should be base crl, not delta")
			if revList.PartitionIdentifier == partIDFromCDP {
				assert.True(t, cmn.CheckCertInCRL(crl, cert1), "Cert 1 NOT in base CRL")
			} else {
				assert.False(t, cmn.CheckCertInCRL(crl, cert1), "Cert 1 is in base CRL")
			}
		}
	})
}

func TestCRLPartitionsMsCompat(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		cdpPrefix := "https://host.dom/crl/part/"
		caID := customCA(t, client, x509v1.PartitionMode_PARTITION_MODE_MSCOMPAT, 0, cdpPrefix+"{{.PartitionId}}")
		waitForTaskGenCrl(t, client, caID)

		caProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "DELTA CRL PROFILE TEST CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		buildEECertProfileWithCDP(t, client, caProfileID)

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "DELTA CRL PROFILE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(caProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		})
		eeProfileIDStr := eeProfileID.String()
		enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   caProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		cert1, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)

		// Verify presence and value of CDP conforms to expectations
		assert.True(t, len(cert1.CRLDistributionPoints) > 0)
		splits := strings.Split(cert1.CRLDistributionPoints[0], cdpPrefix)
		assert.True(t, len(splits) == 2)
		partIDFromCDP := splits[1]

		// Let us also verify the issued certificate record has the correct Partition identifier
		resp := cmn.GetCertificateByID(t, client, enrollResp.Certificate.GetId())
		assert.Equal(t, resp.Certificate.GetIssuanceMetadata().GetPartitionIdentifier(), partIDFromCDP)

		// Revoke cert
		cmn.RevokeEndEntityCertificate(t, client, enrollResp.EndEntity.GetIdUUID(), enrollResp.Certificate.GetIdUUID())

		// Create CRL to include previous revoked cert
		crlGenResp := cmn.GenCrl(t, client, false, caID)

		// cert1 should only appear in the CRL with a matching partition ID
		for _, revList := range crlGenResp.RevocationLists {
			crl, err := x509.ParseRevocationList(revList.GetArtifact().GetData())
			require.NoError(t, err)
			assert.False(t, cmn.CheckDeltaOID(crl), "CRL should be base crl, not delta")
			if revList.PartitionIdentifier == partIDFromCDP {
				assert.True(t, cmn.CheckCertInCRL(crl, cert1), "Cert 1 NOT in base CRL")
			} else {
				assert.False(t, cmn.CheckCertInCRL(crl, cert1), "Cert 1 is in base CRL")
			}
		}
	})
}

func TestCRLPartitionsCDP(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		cdpPrefix := client.BaseURLStr + "{{.VSpath}}" // Note: only cdp's with this template string will serve via VS
		caID := customCA(t, client, x509v1.PartitionMode_PARTITION_MODE_MSCOMPAT, 0, cdpPrefix)

		caProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "DELTA CRL PROFILE TEST CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		buildEECertProfileWithCDP(t, client, caProfileID)

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "DELTA CRL PROFILE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(caProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		})
		eeProfileIDStr := eeProfileID.String()
		enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   caProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		cert1, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)
		// Verify presence and value of CDP conforms to expectations
		assert.True(t, len(cert1.CRLDistributionPoints) > 0)
		parsed, err := url.Parse(cert1.CRLDistributionPoints[0])
		require.NoError(t, err)
		// Revoke cert and generate a CRL for its partition
		cmn.RevokeEndEntityCertificate(t, client, enrollResp.EndEntity.GetIdUUID(), enrollResp.Certificate.GetIdUUID())
		cmn.GenCrl(t, client, false, caID)

		// Use CDP to fetch CRL from VS
		cdpURISegment := parsed.Path + "?" + parsed.RawQuery
		resp, data := client.Get(t, cdpURISegment)
		assert.True(t, resp.StatusCode == http.StatusOK)
		parsedCrl, err := x509.ParseRevocationList(data)
		require.NoError(t, err)
		assert.NotNil(t, parsedCrl)
	})
}
