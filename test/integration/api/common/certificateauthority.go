package common

import (
	"bytes"
	"fmt"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/google/uuid"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	caPublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	caConnect "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1/certificate_authorityv1connect"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

func GetCACerts(t *testing.T, client *api.Client, caID uuid.UUID) *caPublicPB.GetCertificateAuthorityResponse {
	t.Helper()
	return GetCA(t, client, caID)
}

func GetCA(t *testing.T, client *api.Client, caID uuid.UUID) *caPublicPB.GetCertificateAuthorityResponse {
	t.Helper()
	resp, data := client.Get(t, "/v1/issuance/certificate-authorities/"+fmt.Sprint(caID))
	api.CheckResponse(t, resp, data, 200)
	var pbResp caPublicPB.GetCertificateAuthorityResponse
	if err := protojson.Unmarshal(data, &pbResp); err != nil {
		t.Fatal(err)
	}
	return &pbResp
}

func CACreate(t *testing.T, client *api.Client, caConfig *caPB.CertificateAuthority) uuid.UUID {
	t.Helper()
	EnsureX509CertificateAuthorityDefaults(caConfig, 0)

	jsonReq, err := protojson.Marshal(caConfig)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/certificate-authorities", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*caPublicPB.CreateCertificateAuthorityResponse](t, data)
	return pbResp.GetCertificateAuthority().GetIdUUID()
}

func CAUpdate(t *testing.T, client *api.Client, caConfig *caPB.CertificateAuthority) *caPublicPB.UpdateCertificateAuthorityResponse {
	t.Helper()
	EnsureX509CertificateAuthorityDefaults(caConfig, 0)
	jsonReq, err := protojson.Marshal(caConfig)
	tools.FatalIf(t, err)
	resp, data := client.Put(t, fmt.Sprintf("/v1/issuance/certificate-authorities/%s", caConfig.GetIdUUID()), bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*caPublicPB.UpdateCertificateAuthorityResponse](t, data)
}

func CADelete(t *testing.T, client *api.Client, caID uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/issuance/certificate-authorities/", caID)
}

func caServiceClient(client *api.Client) caConnect.CertificateAuthorityServiceClient {
	return caConnect.NewCertificateAuthorityServiceClient(connect.NewClient(connecthttp.NewTransport(client.HTTPClient, client.BaseURLStr, connecthttp.WithReadMaxBytes(0))))
}

func CAActivate(t *testing.T, client *api.Client, caID uuid.UUID) *caPublicPB.ActivateCertificateAuthorityResponse {
	t.Helper()
	svc := caServiceClient(client)
	req := &caPublicPB.ActivateCertificateAuthorityRequest{Id: caID.String()}
	resp, err := svc.ActivateCertificateAuthority(client.ConnectContext(t.Context()), req)
	tools.FatalIf(t, err)
	return resp
}

func CADeactivate(t *testing.T, client *api.Client, caID uuid.UUID) *caPublicPB.DeactivateCertificateAuthorityResponse {
	t.Helper()
	svc := caServiceClient(client)
	req := &caPublicPB.DeactivateCertificateAuthorityRequest{Id: caID.String()}
	resp, err := svc.DeactivateCertificateAuthority(client.ConnectContext(t.Context()), req)
	tools.FatalIf(t, err)
	return resp
}

func CARevoke(t *testing.T, client *api.Client, caID uuid.UUID, reason string) *caPublicPB.RevokeCertificateAuthorityResponse {
	t.Helper()
	svc := caServiceClient(client)
	req := &caPublicPB.RevokeCertificateAuthorityRequest{Id: caID.String(), Reason: reason}
	resp, err := svc.RevokeCertificateAuthority(client.ConnectContext(t.Context()), req)
	tools.FatalIf(t, err)
	return resp
}

func CAUpdateStatusExpectsRejected(t *testing.T, client *api.Client, caID uuid.UUID, status caPB.CertificateAuthorityStatus) {
	t.Helper()
	ca := GetCA(t, client, caID).CertificateAuthority
	ca.Status = status
	svc := caServiceClient(client)
	req := &caPublicPB.UpdateCertificateAuthorityRequest{
		CertificateAuthority: ca,
		UpdateMask:           &fieldmaskpb.FieldMask{Paths: []string{"status"}},
	}
	if _, err := svc.UpdateCertificateAuthority(client.ConnectContext(t.Context()), req); err == nil {
		t.Fatal("expected UpdateCertificateAuthority with status to be rejected")
	}
}

func CAImport(t *testing.T, client *api.Client, ca *caPB.CertificateAuthority, chain []*caPB.CertificateAuthorityArtifact) uuid.UUID {
	t.Helper()
	EnsureX509CertificateAuthorityDefaults(ca, 0)
	svc := caServiceClient(client)
	req := &caPublicPB.ImportCertificateAuthorityRequest{
		CertificateAuthority: ca,
		CertificateChain:     chain,
	}
	resp, err := svc.ImportCertificateAuthority(client.ConnectContext(t.Context()), req)
	tools.FatalIf(t, err)
	return resp.CertificateAuthority.GetIdUUID()
}
