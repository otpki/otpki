package x509

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/otpki/otpki/pkg/converters"

	crmf "github.com/otpki/otpki-pkg/crmf"
	pkiutil "github.com/otpki/otpki-pkg/pkiutil"

	stdx509 "github.com/otpki/iogo/crypto/x509"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	x509v1 "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
)

func TestParseRequestArtifact(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := stdx509.CreateCertificateRequest(rand.Reader, &stdx509.CertificateRequest{Subject: pkix.Name{CommonName: "test"}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, artifact := range []*certificateauthorityv1.CertificateAuthorityArtifact{
		{Format: FormatRequestDER, Data: der},
		{Format: FormatRequestPEM, Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})},
	} {
		request, err := parseRequestArtifact(artifact)
		if err != nil {
			t.Fatal(err)
		}
		if request.Subject.CommonName != "test" {
			t.Fatalf("unexpected subject %q", request.Subject.CommonName)
		}
		if err := request.CheckSignature(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseCRMFRequestArtifact(t *testing.T) {
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyDER, err := stdx509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	var publicKey pkiutil.SubjectPublicKeyInfo
	if _, err := asn1.Unmarshal(publicKeyDER, &publicKey); err != nil {
		t.Fatal(err)
	}
	subjectDER, err := asn1.Marshal(pkix.Name{CommonName: "test"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	message := crmf.CertReqMsg{CertReq: crmf.CertRequest{
		CertReqID: 1,
		CertTemplate: crmf.CertTemplate{
			Subject:   asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 5, IsCompound: true, Bytes: subjectDER},
			PublicKey: publicKey,
		},
	}}
	secondSubjectDER, err := asn1.Marshal(pkix.Name{CommonName: "second"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	second := message
	second.CertReq.CertReqID = 2
	second.CertReq.CertTemplate.Subject.Bytes = secondSubjectDER
	der, err := asn1.Marshal([]struct {
		CertReq crmf.CertRequest
		Popo    asn1.RawValue `asn1:"optional"`
	}{
		{CertReq: message.CertReq, Popo: message.Popo},
		{CertReq: second.CertReq, Popo: second.Popo},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, requests, err := parseCRMFRequestArtifact(&certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestCRMFDER, Data: der})
	if err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 || requests[0].Subject.CommonName != "test" || requests[1].Subject.CommonName != "second" || !samePublicKey(requests[0].PublicKey, signer.Public()) {
		t.Fatal("unexpected CRMF request")
	}
}

func TestParseRequestArtifactRejectsWrongFormat(t *testing.T) {
	if _, err := parseRequestArtifact(&certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatCertificateDER, Data: []byte{1}}); err == nil {
		t.Fatal("expected format error")
	}
}

func TestReasonCode(t *testing.T) {
	code, err := converters.X509RevocationReasonCode("key_compromise")
	if err != nil || code != 1 {
		t.Fatalf("got %d, %v", code, err)
	}
	if _, err := converters.X509RevocationReasonCode("not-a-reason"); err == nil {
		t.Fatal("expected reason error")
	}
}

func TestRegister(t *testing.T) {
	registry := compiletime.NewRegistry()
	if err := Register(registry); err != nil {
		t.Fatal(err)
	}
	provider := registry.CertificateAuthorities()[ID]
	if provider == nil || provider.ID() != ID {
		t.Fatal("x509 provider was not registered")
	}
}

func TestGenerateKeyId(t *testing.T) {
	rsaPk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecdsaPk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mldsaPk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	keyTypes := []crypto.PublicKey{
		rsaPk.Public(),
		ecdsaPk.Public(),
		mldsaPk.Public(),
	}
	hashTypes := []x509v1.HashAlgorithm{
		x509v1.HashAlgorithm_HASH_ALGORITHM_SHA1,
		x509v1.HashAlgorithm_HASH_ALGORITHM_SHA224,
		x509v1.HashAlgorithm_HASH_ALGORITHM_SHA256,
		x509v1.HashAlgorithm_HASH_ALGORITHM_SHA512,
		x509v1.HashAlgorithm_HASH_ALGORITHM_SHAKE128,
		x509v1.HashAlgorithm_HASH_ALGORITHM_SHAKE256,
	}
	for _, public := range keyTypes {
		for _, hashType := range hashTypes {
			ski, err := generateKeyID(public, hashType)
			require.NoError(t, err)
			assert.Len(t, ski, 20)
		}
	}
}

func TestPublicKeyFingerprint(t *testing.T) {
	fixture := newRequestIssuanceFixture(t)
	key := newRequestTestKey(t)
	der, err := stdx509.CreateCertificateRequest(rand.Reader, &stdx509.CertificateRequest{Subject: pkix.Name{CommonName: "fingerprint"}}, key)
	require.NoError(t, err)
	request := &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: der}
	cert := fixture.issue(t, request).CertificateChain[0]
	spki, err := stdx509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	want := sha256.Sum256(spki)
	for _, artifact := range []*certificateauthorityv1.CertificateAuthorityArtifact{
		request, cert,
		{Format: FormatRequestPEM, Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})},
		{Format: FormatCertificatePEM, Data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Data})},
		{Format: FormatRequestCRMFDER, Data: createCRMFRequest(t, key, "different subject", "device.example")},
		{Format: FormatRequestCMCDER, Data: cmcCRMFData(t, crmfRequestMessage(t, 1, key.Public(), "device.example", "different subject"), key)},
	} {
		t.Run(artifact.Format, func(t *testing.T) {
			got, err := fixture.provider.PublicKeyFingerprint(t.Context(), artifact)
			require.NoError(t, err)
			require.Equal(t, base64.URLEncoding.EncodeToString(want[:]), got)
		})
	}
	_, err = fixture.provider.PublicKeyFingerprint(t.Context(), nil)
	require.Error(t, err)
}
