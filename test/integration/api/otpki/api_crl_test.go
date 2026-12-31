package otpki_test

import (
	"math/big"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509PB "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestAutomaticCRLs(t *testing.T) {
	t.Parallel()
	client := api.FullSetup(t, api.DefaultTestPermutation["monolith"])
	caKeyID := cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_RSA_2048)
	profileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
		Name:             "Automatic CRL Test Profile",
		Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_ROOT_CA,
		ValidityDuration: durationpb.New(24 * time.Hour),
	})

	var config x509PB.AuthorityConfig
	require.NoError(t, cmn.X509AuthorityConfigAny("Automatic CRL Test", time.Hour).UnmarshalTo(&config))
	config.DeltaCrlValidityPeriod = durationpb.New(20 * time.Minute)
	packed, err := anypb.New(&config)
	require.NoError(t, err)
	caID := cmn.CACreate(t, client, &caPB.CertificateAuthority{
		Name:                 "Automatic CRL Test",
		KeyId:                new(caKeyID.String()),
		Issuer:               caPB.CertificateAuthorityIssuer_CERTIFICATE_AUTHORITY_ISSUER_SELF_SIGNED,
		CertificateProfileId: profileID.String(),
		ProviderId:           "x509",
		ProviderConfig:       packed,
	})

	require.Eventually(t, func() bool {
		var base, delta bool
		for _, list := range cmn.GetCurrentCrls(t, client, caID).GetRevocationLists() {
			if list.GetIsDelta() {
				delta = true
			} else {
				base = true
			}
		}
		return base && delta
	}, 150*time.Second, time.Second, "worker should generate base and delta CRLs")
}

// TestDeltaCRL cannot be run in parallel since it uses mock time modifications
func TestDeltaCRL(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)
		// Profiles
		caProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "DELTA CRL PROFILE TEST CERT PROFILE",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eepID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "DELTA CRL PROFILE TEST EE PROFILE",
			DefaultCertificateProfileId:   new(caProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
		})
		eepIDStr := eepID.String()
		eeID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eepIDStr,
			CertificateProfileId:   caProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})
		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		eeIDStr := eeID.String()
		enrollResp := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &eeIDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		cert1, err := x509.ParseCertificate(enrollResp.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)

		// Revoke cert
		cmn.RevokeEndEntityCertificate(t, client, enrollResp.EndEntity.GetIdUUID(), enrollResp.Certificate.GetIdUUID())

		// Create first/base CRL
		baseCrl := cmn.GenCrlAndParse(t, client, false, caID)
		assert.False(t, cmn.CheckDeltaOID(baseCrl), "Delta OID in non-delta base CRL")
		assert.True(t, cmn.CheckCertInCRL(baseCrl, cert1), "Cert 1 not in base CRL")

		// Create another cert with a second end entity so the test does not depend on renewal semantics.
		ee2ID := cmn.EECreate(t, client, &eePB.EndEntity{
			LoginId:                "tacocat-2",
			EndEntityProfileId:     enrollResp.EndEntity.EndEntityProfileId,
			CertificateProfileId:   enrollResp.EndEntity.CertificateProfileId,
			CertificateAuthorityId: enrollResp.EndEntity.CertificateAuthorityId,
		})
		ee2IDStr := ee2ID.String()
		enrollResp2 := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &ee2IDStr,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		cert2, err := x509.ParseCertificate(enrollResp2.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)

		// Create first delta, confirm cert 1 not in delta
		deltaCrl := cmn.GenCrlAndParse(t, client, true, caID)
		assert.True(t, cmn.CheckDeltaOID(deltaCrl), "Delta OID not in delta CRL")
		assert.False(t, cmn.CheckCertInCRL(deltaCrl, cert1), "Cert 1 in delta CRL")

		// Verify first delta has a different number than the base CRL
		assert.NotEqual(t, baseCrl.Number.String(), deltaCrl.Number.String(),
			"Delta CRL should have different number than base CRL")
		// Revoke cert 2
		cmn.RevokeEndEntityCertificate(t, client, enrollResp2.EndEntity.GetIdUUID(), enrollResp2.Certificate.GetIdUUID())

		// the revocation reaches peer replicas through pulse invalidation -
		// allow the delta CRL's certificate listing to converge
		var deltaCrl2 *x509.RevocationList
		require.Eventually(t, func() bool {
			deltaCrl2 = cmn.GenCrlAndParse(t, client, true, caID)
			return cmn.CheckDeltaOID(deltaCrl2) && cmn.CheckCertInCRL(deltaCrl2, cert2)
		}, 10*time.Second, 500*time.Millisecond, "Cert 2 not in delta CRL 2")
		assert.True(t, cmn.CheckDeltaOID(deltaCrl2), "Delta OID not in delta CRL 2")
		assert.True(t, cmn.CheckCertInCRL(deltaCrl2, cert2), "Cert 2 not in delta CRL 2")

		// Verify the second delta CRL has a different number than the first delta
		assert.NotEqual(t, deltaCrl2.Number.String(), deltaCrl.Number.String(),
			"Delta CRL 2 should have different number than delta CRL 1")
	})
}

func TestManyCRLNumbers(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)
		first := cmn.GenCrlAndParse(t, client, false, caID)
		compare := first.Number
		for range 16 {
			crl := cmn.GenCrlAndParse(t, client, false, caID)
			assert.True(t, crl.Number.Cmp(big.NewInt(0).Add(compare, big.NewInt(1))) == 0, "expect monotonically increasing crl number")
			compare = crl.Number
		}
	})
}
