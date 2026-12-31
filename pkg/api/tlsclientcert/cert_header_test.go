package tlsclientcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/otpki/iogo/crypto/x509"
)

// testSignedCert creates a cert for cn; when issuer/issuerKey are nil the
// cert is self-signed. Returns the cert and its private key.
func testSignedCert(t *testing.T, cn string, issuer *x509.Certificate, issuerKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	parent := template
	signKey := key
	if issuer != nil {
		parent = issuer
		signKey = issuerKey
	} else {
		template.IsCA = true
		template.BasicConstraintsValid = true
		template.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func certPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func TestParseCertificateHeader(t *testing.T) {
	issuer, issuerKey := testSignedCert(t, "issuer", nil, nil)
	leaf, _ := testSignedCert(t, "leaf", issuer, issuerKey)
	leafPEM := certPEM(leaf)
	issuerPEM := certPEM(issuer)

	// PEM flattened to a single line with spaces instead of newlines, as
	// proxies that strip \n produce.
	spacePEM := whitespace.ReplaceAllString(leafPEM, " ")
	// nginx $ssl_client_cert style: armor intact, lines separated by tabs.
	tabPEM := whitespace.ReplaceAllString(leafPEM, "\t")

	xfcc := `By=spiffe://test/proxy;Hash=abc;Subject="";Cert="` + url.QueryEscape(leafPEM) + `"`

	tests := []struct {
		name    string
		value   string
		wantCNs []string
		wantErr bool
	}{
		{name: "rfc9440", value: RFC9440CertValue(leaf), wantCNs: []string{"leaf"}},
		{name: "rfc9440 chain", value: RFC9440ChainValue([]*x509.Certificate{issuer, leaf}), wantCNs: []string{"leaf", "issuer"}},
		{name: "rfc9440 urlsafe b64", value: ":" + base64.URLEncoding.EncodeToString(leaf.Raw) + ":", wantCNs: []string{"leaf"}},
		{name: "raw pem", value: leafPEM, wantCNs: []string{"leaf"}},
		{name: "raw pem chain", value: leafPEM + issuerPEM, wantCNs: []string{"leaf", "issuer"}},
		{name: "space-flattened pem", value: spacePEM, wantCNs: []string{"leaf"}},
		{name: "tab-flattened pem", value: tabPEM, wantCNs: []string{"leaf"}},
		{name: "path-escaped pem", value: url.PathEscape(leafPEM), wantCNs: []string{"leaf"}},
		{name: "query-escaped pem", value: url.QueryEscape(leafPEM), wantCNs: []string{"leaf"}},
		{name: "query-escaped pem chain", value: url.QueryEscape(leafPEM + issuerPEM), wantCNs: []string{"leaf", "issuer"}},
		{name: "xfcc", value: xfcc, wantCNs: []string{"leaf"}},
		{name: "bare base64 der", value: base64.StdEncoding.EncodeToString(leaf.Raw), wantCNs: []string{"leaf"}},
		{name: "traefik comma der", value: base64.StdEncoding.EncodeToString(leaf.Raw) + "," + base64.StdEncoding.EncodeToString(issuer.Raw), wantCNs: []string{"leaf", "issuer"}},
		{name: "empty", value: "", wantErr: true},
		{name: "garbage", value: "not-a-certificate", wantErr: true},
		{name: "bad rfc9440", value: ":not-base64!:", wantErr: true},
		{name: "unclosed rfc9440", value: ":" + base64.StdEncoding.EncodeToString(leaf.Raw), wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certs, err := ParseCertificateHeader(tc.value)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %d certs", tc.value, len(certs))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.name, err)
			}
			if len(certs) != len(tc.wantCNs) {
				t.Fatalf("expected %d certs, got %d", len(tc.wantCNs), len(certs))
			}
			gotCNs := map[string]bool{}
			for _, c := range certs {
				gotCNs[c.Subject.CommonName] = true
			}
			for _, cn := range tc.wantCNs {
				if !gotCNs[cn] {
					t.Fatalf("missing cert with CN %q in result", cn)
				}
			}
			if certs[0].Subject.CommonName != tc.wantCNs[0] {
				t.Fatalf("expected leaf %q first, got %q", tc.wantCNs[0], certs[0].Subject.CommonName)
			}
		})
	}
}
