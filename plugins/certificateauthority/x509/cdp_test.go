package x509

import (
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
)

func testURIAuthority() *certificateauthorityv1.CertificateAuthority {
	return &certificateauthorityv1.CertificateAuthority{
		Id:    "00000000-0000-0000-0000-000000000001",
		Name:  "My Test CA",
		KeyId: new("00000000-0000-0000-0000-000000000002"),
	}
}

func TestRenderURIsEncodesTemplateValues(t *testing.T) {
	ca := testURIAuthority()
	parent := &stdx509.Certificate{
		Subject:      pkix.Name{CommonName: "Issuer CA", Organization: []string{"Org"}},
		SerialNumber: big.NewInt(42),
		Raw:          []byte("issuer-der"),
	}
	out, err := renderURIs(t.Context(), []string{
		"http://localhost/{{.IssuerCN}}/crl.crl",
		"http://localhost/crl?issuer={{.IssuerDN}}",
		"http://localhost/{{.CertificateAuthorityName}}",
	}, ca, parent, "1234", "part 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("expected 3 URIs, got %v", out)
	}
	if out[0] != "http://localhost/Issuer%20CA/crl.crl" {
		t.Fatalf("unexpected CDP URI %q", out[0])
	}
	parsed, err := url.Parse(out[1])
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.Query().Get("issuer"); got != parent.Subject.String() {
		t.Fatalf("decoded issuer query %q, want %q", got, parent.Subject.String())
	}
	if strings.Contains(out[1], " ") {
		t.Fatalf("unencoded space in URI %q", out[1])
	}
	if out[2] != "http://localhost/My%20Test%20CA" {
		t.Fatalf("unexpected CA name URI %q", out[2])
	}
}

func TestRenderURIsVSPathAppendsEncodedQuery(t *testing.T) {
	ca := testURIAuthority()
	parent := &stdx509.Certificate{
		Subject:      pkix.Name{CommonName: "Issuer CA"},
		SerialNumber: big.NewInt(42),
		Raw:          []byte("issuer-der"),
	}
	out, err := renderURIs(t.Context(), []string{"http://localhost{{.VSpath}}"}, ca, parent, "1234", "part 1")
	if err != nil {
		t.Fatal(err)
	}
	want := "http://localhost/v1/validation/cdp.crl?certHash=" + helpers.GenerateCertThumbprintSHA1(parent) + "&partId=part%201"
	if out[0] != want {
		t.Fatalf("unexpected VS CDP URI %q, want %q", out[0], want)
	}
	parsed, err := url.Parse(out[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.Query().Get("partId"); got != "part 1" {
		t.Fatalf("decoded partId %q, want %q", got, "part 1")
	}
}

func TestRenderURIsNormalizesLiteralTemplateText(t *testing.T) {
	ca := testURIAuthority()
	out, err := renderURIs(t.Context(), []string{"http://localhost/my crl/issuer.crl"}, ca, nil, "1234", "")
	if err != nil {
		t.Fatal(err)
	}
	if out[0] != "http://localhost/my%20crl/issuer.crl" {
		t.Fatalf("unexpected normalized URI %q", out[0])
	}
}

func TestRenderURIsRejectsUnparseableURI(t *testing.T) {
	ca := testURIAuthority()
	parent := &stdx509.Certificate{
		Subject:      pkix.Name{CommonName: "Issuer CA"},
		SerialNumber: big.NewInt(42),
	}
	if _, err := renderURIs(t.Context(), []string{"http://{{.IssuerCN}}/crl.crl"}, ca, parent, "1234", ""); err == nil {
		t.Fatal("expected error for issuer CN rendered into URI host")
	}
}
