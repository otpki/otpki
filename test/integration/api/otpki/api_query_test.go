package otpki_test

import (
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	certificatePublicv1 "github.com/otpki/otpki/gen/otpki/public/issuance/certificate/v1"
	caPublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	certProfilePublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_profile/v1"
	endEntityPB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity/v1"
	endEntityProfilePB "github.com/otpki/otpki/gen/otpki/public/issuance/end_entity_profile/v1"
	keyServicePB "github.com/otpki/otpki/gen/otpki/public/issuance/key/v1"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/otpki/pgprotopaginate/paginate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestAPIQueries(t *testing.T) {
	t.Parallel()
	api.RunWithPermutations(t, api.DefaultTestPermutation, api.FullSetup, func(t *testing.T, client *api.Client) {
		t.Helper()
		caID, _, _ := cmn.Bootstrap(t, client)
		waitForTaskGenCrl(t, client, caID)

		// Get CAs, expect test CA
		caListResp := cmn.GetList[*caPublicPB.GetCertificateAuthorityListResponse](t, client, "certificate-authorities", paginate.NewQueryClient().SortDesc("id"))
		assert.Equal(t, int64(1), caListResp.Pagination.TotalCount, "There should be 1 test CA")
		// Filter and expect none
		name := "A name that No CA should have, because its bad"
		caListResp = cmn.GetList[*caPublicPB.GetCertificateAuthorityListResponse](t, client, "certificate-authorities", paginate.NewQueryClient().SortDesc("id").Eq("name", name))
		assert.Equal(t, int64(0), caListResp.Pagination.TotalCount, "No results should be found")
		assert.Empty(t, caListResp.Data, "Results should be empty")

		// Get a cert from a CSR - Generate default profiles:
		endEntityCertProfileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name:             "TEST CERTIFICATE PROFILE - 1",
			Purpose:          certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(1 * time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name:                          "TEST EE PROFILE - 1",
			DefaultCertificateProfileId:   new(endEntityCertProfileID.String()),
			DefaultCertificateAuthorityId: new(caID.String()),
			AllowedRequests:               2,
		})
		eeProfileIDStr := eeProfileID.String()
		caProfileName := "TEST CERTIFICATE PROFILE - 1"
		caProfileResp := cmn.GetList[*certProfilePublicPB.GetCertificateProfileListResponse](t, client, "profiles/certificate", paginate.NewQueryClient().SortDesc("id").Eq("name", caProfileName))
		assert.Equal(t, int64(1), caProfileResp.Pagination.TotalCount, "Expect 1 to match our filter")
		assert.Equal(t, caProfileName, caProfileResp.Data[0].Name, "expect name match")

		eeProfileName := "TEST EE PROFILE - 1"
		eeProfileResp := cmn.GetList[*endEntityProfilePB.GetEndEntityProfileListResponse](t, client, "profiles/end-entity", paginate.NewQueryClient().SortDesc("id").Eq("name", eeProfileName))
		assert.Equal(t, int64(1), eeProfileResp.Pagination.TotalCount, "Expect 1 to match our filter")
		assert.Equal(t, eeProfileName, eeProfileResp.Data[0].Name, "expect name match")

		csr, _ := cmn.CreateCSR(t, &x509.CertificateRequest{})
		enrollResp := cmn.CreateEnrollmentWithEndEntity(t, client, &enrollPB.EnrollmentRequest{
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		}, &eePB.EndEntity{
			LoginId:                "tacocat",
			EndEntityProfileId:     eeProfileIDStr,
			CertificateProfileId:   endEntityCertProfileID.String(),
			CertificateAuthorityId: caID.String(),
		})

		// Query generate EE
		eeResp := cmn.GetList[*endEntityPB.GetEndEntityListResponse](t, client, "end-entities", paginate.NewQueryClient().SortDesc("id").Eq("id", enrollResp.EndEntity.GetIdUUID()))
		assert.Equal(t, int64(1), eeResp.Pagination.TotalCount, "Expect 1 to match our filter")

		enrollResp2 := cmn.CreateEnrollmentForExistingEndEntity(t, client, &enrollPB.EnrollmentRequest{
			EndEntityId: &enrollResp.EndEntity.Id,
			Request: &caPB.CertificateAuthorityArtifact{
				Format: "pkcs10-der",
				Data:   csr,
			},
		})
		// Revoke
		cmn.RevokeEndEntityCertificate(t, client, enrollResp2.EndEntity.GetIdUUID(), enrollResp2.Certificate.GetIdUUID())
		// Generate CRL
		crlData := cmn.GenCrlAndParse(t, client, false, caID)
		if _, err := x509.ParseRevocationList(crlData.Raw); err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(enrollResp2.Certificate.GetCertificateChain()[0].GetData())
		require.NoError(t, err)

		// Query a range, expect many
		resp := cmn.GetList[*certificatePublicv1.GetCertificateListResponse](t, client, "certificates", paginate.NewQueryClient().
			SortDesc("created_at").
			Between("not_before", timestamppb.New(cert.NotBefore.Add(-time.Hour*24)), timestamppb.New(cert.NotBefore.Add(time.Hour*24))),
		)
		assert.True(t, resp.Pagination.TotalCount > 1, "There should be many matching certs")

		before := cmn.GetList[*keyServicePB.GetKeyListResponse](t, client, "keys", paginate.NewQueryClient().SortDesc("id"))
		_ = cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_ECDSA_P256)
		_ = cmn.KeyCreate(t, client, keyPB.KeyType_KEY_TYPE_ECDSA_P256)
		keysResp := cmn.GetList[*keyServicePB.GetKeyListResponse](t, client, "keys", paginate.NewQueryClient().SortDesc("id"))
		assert.Equal(t, before.Pagination.TotalCount+2, keysResp.Pagination.TotalCount, "Both new keys appear without a filter")

		keysResp = cmn.GetList[*keyServicePB.GetKeyListResponse](t, client, "keys", paginate.NewQueryClient().SortDesc("id").Eq("key_type", int(keyPB.KeyType_KEY_TYPE_ECDSA_P256)))
		assert.True(t, keysResp.Pagination.TotalCount == 2, "There are 2 keys with filter")
		for i := range keysResp.Data {
			assert.True(t, keysResp.Data[i].KeyType == keyPB.KeyType_KEY_TYPE_ECDSA_P256, "Keytype filter should have results that match the filtered type")
		}

		certList := cmn.GetList[*certificatePublicv1.GetCertificateListResponse](t, client, "certificates",
			paginate.NewQueryClient().
				SortDesc("not_before").
				Eq("provider_id", "x509"),
		)
		assert.True(t, certList.Pagination.TotalCount > 0, "There should be certificates with provider x509")

		// TODO: Shouldn't we be returning sort keys used in the response, so that we can decouple the request state from the response body?

		// assert.True(t, resp.Pagination. == "protocol_used", "should be able to sort by protocol")
		// for i := range resp.Data {
		//	assert.True(t, resp.Data[i].ProtocolUsed == certificate.IssuingProtocol_ISSUING_PROTOCOL_API, "protocol should match filter")
		// }
		// Test all the GET routes (nil filters)
		_ = cmn.GetList[*caPublicPB.GetCertificateAuthorityListResponse](t, client, "certificate-authorities", paginate.NewQueryClient().SortDesc("created_at"))
		// assert.True(t, getCAsResp.Pagination.Sort == "created_at", "should be sorted by key as specified")
		// assert.True(t, getCAsResp.Pagination.Order == query.SortOrder_SORT_ORDER_DESC, "should be sorted in order as specified")
		_ = cmn.GetList[*certificatePublicv1.GetCertificateListResponse](t, client, "certificates", paginate.NewQueryClient().SortAsc("created_at"))
		// assert.True(t, getCertsResp.Pagination.Sort == "created_at", "should be sorted by key as specified")
		// assert.True(t, getCertsResp.Pagination.Order == query.SortOrder_SORT_ASC, "should be sorted in order as specified")
		_ = cmn.GetList[*endEntityPB.GetEndEntityListResponse](t, client, "end-entities", paginate.NewQueryClient().SortAsc("updated_at"))
		// assert.True(t, getEEsResp.Pagination.Sort == "updated_at", "should be sorted by key as specified")
		// assert.True(t, getEEsResp.Pagination.Order == query.SortOrder_SORT_ASC, "should be sorted in order as specified")
		_ = cmn.GetList[*keyServicePB.GetKeyListResponse](t, client, "keys", paginate.NewQueryClient().SortDesc("created_at"))
		// assert.True(t, getKeysResp.Pagination.Sort == "created_at", "should be sorted by key as specified")
		// assert.True(t, getKeysResp.Pagination.Order == query.SortOrder_SORT_ORDER_DESC, "should be sorted in order as specified")
		_ = cmn.GetList[*certProfilePublicPB.GetCertificateProfileListResponse](t, client, "profiles/certificate", paginate.NewQueryClient().SortDesc("updated_at"))
		// assert.True(t, getProfilesResp.Pagination.Sort == "updated_at", "should be sorted by key as specified")
		// assert.True(t, getProfilesResp.Pagination.Order == query.SortOrder_SORT_ORDER_DESC, "should be sorted in order as specified")
	})
}
