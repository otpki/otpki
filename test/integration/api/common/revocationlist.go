package common

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	caPublicPB "github.com/otpki/otpki/gen/otpki/public/issuance/certificate_authority/v1"
	"github.com/otpki/otpki/test/integration/api"
	"google.golang.org/protobuf/encoding/protojson"
)

func GetCurrentCrls(t *testing.T, client *api.Client, caID uuid.UUID) *caPublicPB.GetCurrentRevocationListsResponse {
	t.Helper()
	resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/certificate-authorities/%s/revocation-lists", caID))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*caPublicPB.GetCurrentRevocationListsResponse](t, data)
}

// NOTICE: this assumes CA has NONE for partition mode, use other generate CRL functions for partitioned crls
func GenCrlAndParse(t *testing.T, client *api.Client, delta bool, caID uuid.UUID) *x509.RevocationList {
	t.Helper()

	pbResp := GenCrl(t, client, delta, caID)
	crls := []*x509.RevocationList{}
	for _, revList := range pbResp.RevocationLists {
		crlData, err := x509.ParseRevocationList(revList.GetArtifact().GetData())
		if err != nil {
			t.Fatal(err)
		}
		crls = append(crls, crlData)
	}
	return crls[0]
}

func GenCrl(t *testing.T, client *api.Client, delta bool, caID uuid.UUID) *caPublicPB.CreateRevocationListResponse {
	t.Helper()
	req := caPublicPB.CreateRevocationListRequest{
		IsDelta: delta,
	}
	jsonReq, err := protojson.Marshal(&req)
	if err != nil {
		t.Fatal(err)
	}
	resp, data := client.Post(t, fmt.Sprintf("/v1/issuance/certificate-authorities/%s/generate-revocation-list", caID), bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*caPublicPB.CreateRevocationListResponse](t, data)
}

func GetLatestCrlFromCDP(t *testing.T, client *api.Client, cdpURI string) *x509.RevocationList {
	t.Helper()
	// split off the host and port because we are testing against a random local host
	splits := strings.Split(cdpURI, "/v1/")
	routeURL := "/v1/" + splits[1]
	resp, data := client.Get(t, routeURL)
	api.CheckResponse(t, resp, data, 200)
	parsed, err := x509.ParseRevocationList(data)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func CheckCertInCRL(revList *x509.RevocationList, cert *x509.Certificate) bool {
	if len(revList.RevokedCertificateEntries) > 0 {
		for _, revokedCert := range revList.RevokedCertificateEntries {
			if revokedCert.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return true
			}
		}
	}

	return false
}

func CheckOID(revList *x509.RevocationList, oidStr string) bool {
	for _, ext := range revList.Extensions {
		if ext.Id.String() == oidStr {
			return true
		}
	}

	return false
}

func CheckDeltaOID(revList *x509.RevocationList) bool {
	return CheckOID(revList, "2.5.29.27")
}
