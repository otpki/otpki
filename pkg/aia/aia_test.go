package aia

import (
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	revocation_listv1 "github.com/otpki/otpki/gen/otpki/public/validation/revocation_list/v1"
)

func testSigningCert() *x509.Certificate {
	return &x509.Certificate{
		Subject:      pkix.Name{CommonName: "Issuer CA", Organization: []string{"Org"}},
		SerialNumber: big.NewInt(7),
		Raw:          []byte("issuer-der"),
	}
}

func TestRenderAllCdpsEncodesValues(t *testing.T) {
	ca := &caPB.CertificateAuthorityNative{Name: "My CA"}
	cert := testSigningCert()
	out, err := RenderAllCdps([]string{
		"https://x{{.VSpath}}",
		"https://y/{{.IssuerCN}}/{{.CertificateAuthorityName}}",
	}, ca, cert, "part 1", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 CDPs, got %v", out)
	}
	wantVS := "https://x/v1/validation/cdp.crl?certHash=" + helpers.GenerateCertThumbprintSHA1(cert) + "&partId=part%201&freshest=true"
	if out[0] != wantVS {
		t.Fatalf("unexpected VS CDP %q, want %q", out[0], wantVS)
	}
	if out[1] != "https://y/Issuer%20CA/My%20CA" {
		t.Fatalf("unexpected templated CDP %q", out[1])
	}
}

// The query key derived from an incoming CDP request must match the query
// string embedded in certificates, or VS cache lookups miss.
func TestGetCdpQueryKeyMatchesRenderedCDP(t *testing.T) {
	ca := &caPB.CertificateAuthorityNative{Name: "My CA"}
	cert := testSigningCert()
	out, err := RenderAllCdps([]string{"https://x{{.VSpath}}"}, ca, cert, "part 1", true)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(out[0])
	if err != nil {
		t.Fatal(err)
	}
	msg := &revocation_listv1.CRLDistributionPointRequest{
		CertHash: parsed.Query().Get("certHash"),
		PartId:   parsed.Query().Get("partId"),
		Freshest: parsed.Query().Get("freshest") == "true",
	}
	if got, want := GetCdpQueryKey(msg), "?"+parsed.RawQuery; got != want {
		t.Fatalf("query key %q does not match rendered CDP query %q", got, want)
	}
}

func TestRenderAllIssuerUrisEncodesValues(t *testing.T) {
	ca := &caPB.CertificateAuthority{Name: "My CA"}
	cert := testSigningCert()
	caCertID := uuid.New()
	out, err := RenderAllIssuerUris(t.Context(), []string{
		"https://x{{.VSpath}}",
		"https://y/{{.IssuerCN}}",
	}, ca, cert, caCertID)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 issuer URIs, got %v", out)
	}
	wantVS := "https://x/v1/validation/certificates/" + caCertID.String() + "/certificate.cer"
	if out[0] != wantVS {
		t.Fatalf("unexpected VS issuer URI %q, want %q", out[0], wantVS)
	}
	if out[1] != "https://y/Issuer%20CA" {
		t.Fatalf("unexpected issuer URI %q", out[1])
	}
	for _, u := range out {
		if strings.Contains(u, " ") {
			t.Fatalf("unencoded space in URI %q", u)
		}
	}
}

func TestRenderIssuerURIsWithoutCertificateID(t *testing.T) {
	ca := &caPB.CertificateAuthority{Name: "My CA"}
	cert := testSigningCert()
	if _, err := RenderAllIssuerUris(t.Context(), nil, ca, nil, uuid.Nil); err != nil {
		t.Fatalf("no issuer URIs should render without a certificate ID: %v", err)
	}
	const issuerURL = "https://pki.test/root.cer"
	out, err := RenderAllIssuerUris(t.Context(), []string{issuerURL}, ca, cert, uuid.Nil)
	if err != nil || len(out) != 1 || out[0] != issuerURL {
		t.Fatalf("rendered issuer URIs = %v, error = %v", out, err)
	}
	for _, uri := range []string{"https://pki.test{{.VSpath}}", "https://pki.test/{{ $.CertificateId }}"} {
		if _, err := RenderAllIssuerUris(t.Context(), []string{uri}, ca, cert, uuid.Nil); err == nil {
			t.Errorf("expected missing certificate ID to prevent rendering %q", uri)
		}
	}
}
