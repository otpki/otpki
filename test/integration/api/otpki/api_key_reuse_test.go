package otpki_test

import (
	"crypto"
	"crypto/rand"
	"crypto/x509/pkix"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/otpki/iogo/crypto/x509"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	enrollerPB "github.com/otpki/otpki/gen/otpki/public/enrollment/enroller/v1"
	enrollerConnect "github.com/otpki/otpki/gen/otpki/public/enrollment/enroller/v1/enrollerv1connect"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/test/integration/api"
	cmn "github.com/otpki/otpki/test/integration/api/common"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestCAKeyReusePolicy(t *testing.T) {
	api.RunWithPermutations(t, api.DefaultTestPermutation, fullSetupWithEnroller, func(t *testing.T, setup *approvalInternalSetup) {
		t.Helper()
		client := setup.client
		caID, _, _ := cmn.Bootstrap(t, client)
		profileID := cmn.CertProfileCreate(t, client, &certProfilePB.CertificateProfile{
			Name: "Key Reuse Certificate Profile", Purpose: certProfilePB.CertificateProfilePurpose_CERTIFICATE_PROFILE_PURPOSE_END_ENTITY,
			ValidityDuration: durationpb.New(time.Hour),
		})
		eeProfileID := cmn.EEProfileCreate(t, client, &eeProfilePB.EndEntityProfile{
			Name: "Key Reuse EE Profile", AllowedRequests: 4,
			DefaultCertificateProfileId: new(profileID.String()), DefaultCertificateAuthorityId: new(caID.String()),
		})
		csr, private := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "key-reuse"}})
		signer, ok := private.(crypto.Signer)
		require.True(t, ok)
		request := func(name string, key crypto.Signer) *enrollPB.EnrollmentRequest {
			t.Helper()
			id := cmn.EECreate(t, client, &eePB.EndEntity{
				LoginId: name, EndEntityProfileId: eeProfileID.String(), CertificateProfileId: profileID.String(), CertificateAuthorityId: caID.String(),
			})
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
			require.NoError(t, err)
			return &enrollPB.EnrollmentRequest{EndEntityId: new(id.String()), Request: &caPB.CertificateAuthorityArtifact{Format: "pkcs10-der", Data: der}}
		}
		first := request("key-reuse", signer)
		first.Request.Data = csr
		issued := cmn.CreateEnrollmentForExistingEndEntity(t, client, first)
		second := cmn.CreateEnrollmentForExistingEndEntity(t, client, first)
		require.False(t, cmn.GetCA(t, client, caID).CertificateAuthority.GetRejectKeyReuse())

		setPolicy := func(enabled bool) {
			t.Helper()
			body := `{"rejectKeyReuse":false}`
			if enabled {
				body = `{"rejectKeyReuse":true}`
			}
			resp, data := client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(body))
			api.CheckResponse(t, resp, data, 200)
			// Peer replicas learn the update through asynchronous cache invalidation.
			require.Eventually(t, func() bool {
				return cmn.GetCA(t, client, caID).CertificateAuthority.GetRejectKeyReuse() == enabled
			}, 75*time.Second, 250*time.Millisecond)
		}
		setUnique := func(enabled bool) {
			t.Helper()
			body := fmt.Sprintf(`{"enforceUniquePublicKeys":%t}`, enabled)
			resp, data := client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(body))
			api.CheckResponse(t, resp, data, 200)
			require.Eventually(t, func() bool {
				return cmn.GetCA(t, client, caID).CertificateAuthority.GetEnforceUniquePublicKeys() == enabled
			}, 75*time.Second, 250*time.Millisecond)
		}
		// Simulate certificates issued before public-key indexing existed.
		dbCtx := superAdminContext(t.Context())
		for _, cert := range []*enrollPB.EnrollmentResponse{issued, second} {
			require.NoError(t, setup.db.SetCertificatePublicKeyHash(dbCtx, sqlDB.SetCertificatePublicKeyHashParams{ID: cert.Certificate.GetIdUUID()}))
		}
		setUnique(true)
		cmn.CreateEnrollmentForExistingEndEntity(t, client, first)
		blocked := request("reuse-other-ee", signer)
		resp, data := cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, blocked, "", "")
		api.CheckResponse(t, resp, data, 400)
		setPolicy(true)
		resp, data = cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, first, "", "")
		api.CheckResponse(t, resp, data, 400)
		setUnique(false)
		resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(`{"ephemeralCertificate":true}`))
		api.CheckResponse(t, resp, data, 400)
		require.False(t, cmn.GetCA(t, client, caID).CertificateAuthority.GetEphemeralCertificate())
		resp, data = cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, blocked, "", "")
		api.CheckResponse(t, resp, data, 400)
		cmn.RevokeEndEntityCertificate(t, client, caID, issued.Certificate.GetIdUUID())
		resp, data = cmn.CreateEnrollmentForExistingEndEntityRaw(t, client, blocked, "", "")
		api.CheckResponse(t, resp, data, 400)

		// Both policies serialize ownership checks across different end entities.
		for _, uniqueOnly := range []bool{false, true} {
			setPolicy(!uniqueOnly)
			setUnique(uniqueOnly)
			_, fresh := cmn.CreateCSR(t, &x509.CertificateRequest{})
			freshSigner, ok := fresh.(crypto.Signer)
			require.True(t, ok)
			requests := []*enrollPB.EnrollmentRequest{
				request(fmt.Sprintf("fresh-one-%t", uniqueOnly), freshSigner),
				request(fmt.Sprintf("fresh-two-%t", uniqueOnly), freshSigner),
			}
			svc := enrollerConnect.NewEnrollerServiceClient(connect.NewClient(connecthttp.NewTransport(client.HTTPClient, client.BaseURLStr)))
			ctx := client.ConnectContext(t.Context())
			results := make(chan error, len(requests))
			for _, req := range requests {
				go func() {
					_, err := svc.Enroll(ctx, &enrollerPB.EnrollRequest{Enrollment: req})
					results <- err
				}()
			}
			successes := 0
			for range requests {
				if err := <-results; err == nil {
					successes++
				} else {
					require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
				}
			}
			require.Equal(t, 1, successes, "only one enrollment with the fresh key succeeds")
		}
		unindexed, err := setup.db.SelectIssuedCertificatesWithoutPublicKeyHash(dbCtx, sqlDB.SelectIssuedCertificatesWithoutPublicKeyHashParams{
			IssuedByCertificateAuthorityID: caID, ProviderID: "x509",
		})
		require.NoError(t, err)
		require.Empty(t, unindexed, "successful issuance indexes historical certificates")
		setPolicy(false)
		setUnique(false)
		cmn.CreateEnrollmentForExistingEndEntity(t, client, blocked)
		resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(`{"ephemeralCertificate":true}`))
		api.CheckResponse(t, resp, data, 200)
		resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(`{"rejectKeyReuse":true}`))
		api.CheckResponse(t, resp, data, 400)
		require.False(t, cmn.GetCA(t, client, caID).CertificateAuthority.GetRejectKeyReuse())
		resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(`{"enforceUniquePublicKeys":true}`))
		api.CheckResponse(t, resp, data, 400)
		resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(`{"ephemeralCertificate":false,"enforceUniquePublicKeys":true}`))
		api.CheckResponse(t, resp, data, 200)
		resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(`{"ephemeralCertificate":true}`))
		api.CheckResponse(t, resp, data, 400)

		for _, policy := range []struct{ renewal, unique bool }{
			{false, false}, {true, false}, {false, true}, {true, true},
		} {
			body := fmt.Sprintf(`{"ephemeralEndEntity":true,"rejectKeyReuse":%t,"enforceUniquePublicKeys":%t}`, policy.renewal, policy.unique)
			resp, data = client.Patch(t, "/v1/issuance/certificate-authorities/"+caID.String(), strings.NewReader(body))
			api.CheckResponse(t, resp, data, 200)
			name := fmt.Sprintf("ephemeral-%t-%t", policy.renewal, policy.unique)
			inline := &eePB.EndEntity{
				LoginId: name, EndEntityProfileId: eeProfileID.String(),
				CertificateProfileId: profileID.String(), CertificateAuthorityId: caID.String(),
			}
			newRequest := func() *enrollPB.EnrollmentRequest {
				t.Helper()
				der, _ := cmn.CreateCSR(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}})
				return &enrollPB.EnrollmentRequest{Request: &caPB.CertificateAuthorityArtifact{Format: "pkcs10-der", Data: der}}
			}
			req := newRequest()
			issued := cmn.CreateEnrollmentWithEndEntity(t, client, req, inline)
			require.Empty(t, issued.Certificate.IssuanceMetadata.GetEndEntityId())
			require.NotEmpty(t, issued.Certificate.GetId())
			want := 200
			if policy.renewal || policy.unique {
				want = 400
			}
			resp, data = cmn.CreateEnrollmentRaw(t, client, req, inline)
			api.CheckResponse(t, resp, data, want)
			cmn.CreateEnrollmentWithEndEntity(t, client, newRequest(), inline)

			// A profile must not bypass the CA's persistence requirement.
			resp, data = client.Patch(t, "/v1/issuance/profiles/certificate/"+profileID.String(), strings.NewReader(`{"ephemeralCertificate":true}`))
			api.CheckResponse(t, resp, data, 200)
			resp, data = cmn.CreateEnrollmentRaw(t, client, newRequest(), inline)
			api.CheckResponse(t, resp, data, want)
			resp, data = client.Patch(t, "/v1/issuance/profiles/certificate/"+profileID.String(), strings.NewReader(`{"ephemeralCertificate":false}`))
			api.CheckResponse(t, resp, data, 200)
		}
	})
}
