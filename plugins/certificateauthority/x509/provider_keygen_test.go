package x509

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"testing"

	x509lib "github.com/otpki/iogo/crypto/x509"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	"github.com/stretchr/testify/require"
)

func TestESTServerKeygenTreatsCSRAsTemplate(t *testing.T) {
	t.Parallel()
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509lib.CreateCertificateRequest(rand.Reader, &x509lib.CertificateRequest{
		Subject:  pkix.Name{CommonName: "device"},
		DNSNames: []string{"device.example"},
	}, clientKey)
	require.NoError(t, err)
	csr, err := x509lib.ParseCertificateRequest(der)
	require.NoError(t, err)

	badSignature := bytes.Clone(der)
	badSignature[len(badSignature)-1] ^= 1
	badPublicKey := bytes.Clone(der)
	spkiOffset := bytes.Index(badPublicKey, csr.RawSubjectPublicKeyInfo)
	require.NotEqual(t, -1, spkiOffset)
	spkiEnd := spkiOffset + len(csr.RawSubjectPublicKeyInfo)
	// Replace the P-256 point coordinates with zero while keeping valid DER.
	clear(badPublicKey[spkiEnd-64 : spkiEnd])

	for _, tc := range []struct {
		name string
		der  []byte
	}{
		{name: "invalid signature", der: badSignature},
		{name: "invalid public key", der: badPublicKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			artifact := &caPB.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: tc.der}
			provider := &Provider{}
			request := &sdk.ServerKeygenRequest{SigningRequest: artifact, Signer: serverKey}
			_, err := provider.PrepareServerKeygenRequest(t.Context(), request)
			require.Error(t, err)

			request.Protocol = certificatePB.IssuingProtocol_ISSUING_PROTOCOL_EST
			resigned, err := provider.PrepareServerKeygenRequest(t.Context(), request)
			require.NoError(t, err)
			issuedCSR, err := parseRequestArtifact(resigned)
			require.NoError(t, err)
			require.NoError(t, issuedCSR.CheckSignature())
			require.Equal(t, serverKey.Public(), issuedCSR.PublicKey)
			require.Equal(t, csr.Subject, issuedCSR.Subject)
			require.Equal(t, csr.DNSNames, issuedCSR.DNSNames)
		})
	}
}
