package x509

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"slices"

	crmf "github.com/otpki/otpki-pkg/crmf"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/plugins/certificateauthority/x509/cmc"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	alternativePublicKeyOID          = asn1.ObjectIdentifier{2, 5, 29, 72}
	alternativeSignatureAlgorithmOID = asn1.ObjectIdentifier{2, 5, 29, 73}
	alternativeSignatureValueOID     = asn1.ObjectIdentifier{2, 5, 29, 74}
)

func validateAlternativeCertificateRequest(csr *stdx509.CertificateRequest) error {
	if csr.AlternativePublicKey == nil {
		if csr.AlternativeSignatureAlgorithm != stdx509.UnknownSignatureAlgorithm || len(csr.AlternativeSignature) != 0 {
			return x509Err.Base().Errorf("PKCS#10 request alternative signature is missing its public key")
		}
		return nil
	}
	if err := csr.CheckAltSignature(); err != nil {
		return x509Err.Base().Wrapf(err, "verify PKCS#10 alternative signature")
	}
	return nil
}

func alternativePublicKeyExtension(publicKey any) (*pkix.Extension, error) {
	if publicKey == nil {
		return nil, nil
	}
	der, err := stdx509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "marshal alternative public key")
	}
	return &pkix.Extension{Id: alternativePublicKeyOID, Value: der}, nil
}

func hasAlternativeKeyExtension(extensions []pkix.Extension) bool {
	for _, extension := range extensions {
		if extension.Id.Equal(alternativePublicKeyOID) ||
			extension.Id.Equal(alternativeSignatureAlgorithmOID) ||
			extension.Id.Equal(alternativeSignatureValueOID) {
			return true
		}
	}
	return false
}

func validateIPRanges(values []string) error {
	for _, value := range values {
		if _, _, err := net.ParseCIDR(value); err != nil {
			return x509Err.Base().Wrapf(err, "invalid IP range %q", value)
		}
	}
	return nil
}

func parseCRMFRequestArtifact(artifact *certificateauthorityv1.CertificateAuthorityArtifact) ([]crmf.CertReqMsg, []*stdx509.CertificateRequest, error) {
	if artifact == nil || artifact.GetFormat() != FormatRequestCRMFDER {
		return nil, nil, x509Err.Base().Errorf("x509 CRMF signing request package is required")
	}
	requests, err := crmf.UnmarshalCertReqMessagesWithRaw(artifact.GetData())
	if err != nil {
		return nil, nil, x509Err.Base().Wrapf(err, "parse CRMF request package")
	}
	if len(requests) == 0 {
		return nil, nil, x509Err.Base().Errorf("CRMF request package is empty")
	}

	parsed := make([]*stdx509.CertificateRequest, 0, len(requests))
	for _, request := range requests {
		csr, err := certReqMsgToCSR(request)
		if err != nil {
			return nil, nil, err
		}
		parsed = append(parsed, csr)
	}
	return requests, parsed, nil
}

// verifyCRMFRequestPOP performs the proof-of-possession check available on a
// bare CRMF request package: signature-style POPOSigningKey proofs are
// verified against the certified public key. raVerified and
// challenge/response POP styles are attested or completed by the submitting
// protocol layer (for example CMP verifies message protection before
// forwarding the CertReqMsg) — the provider cannot adjudicate them here.
func verifyCRMFRequestPOP(msgs []crmf.CertReqMsg) error {
	for i := range msgs {
		if err := cmc.VerifyCertReqMsgSignaturePOP(msgs[i]); err != nil {
			return x509Err.Base().Wrapf(err, "verify CRMF request %d proof of possession", i)
		}
	}
	return nil
}

// certReqMsgToCSR converts a CRMF CertReqMsg into a synthetic
// x509.CertificateRequest carrying the request's subject, public key, and
// extension list. The returned request has no signature material; callers
// must verify CRMF proof-of-possession separately (POP fields or CMC
// identity/encryption controls).
func certReqMsgToCSR(request crmf.CertReqMsg) (*stdx509.CertificateRequest, error) {
	template := request.CertReq.CertTemplate
	if hasAlternativeKeyExtension(template.Extensions) {
		return nil, x509Err.Base().Errorf("CRMF alternative public key extensions are not supported")
	}
	subjectDER := template.Subject.Bytes
	var subject pkix.Name
	if len(subjectDER) > 0 {
		var subjectRDN pkix.RDNSequence
		if _, err := asn1.Unmarshal(subjectDER, &subjectRDN); err != nil {
			return nil, x509Err.Base().Wrapf(err, "parse CRMF request %d subject", request.CertReq.CertReqID)
		}
		subject.FillFromRDNSequence(&subjectRDN)
	}

	publicKeyDER, err := asn1.Marshal(template.PublicKey)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "marshal CRMF request %d public key", request.CertReq.CertReqID)
	}
	publicKey, err := stdx509.ParsePKIXPublicKey(publicKeyDER)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "parse CRMF request %d public key", request.CertReq.CertReqID)
	}
	return &stdx509.CertificateRequest{
		RawSubject: slices.Clone(subjectDER),
		Subject:    subject,
		PublicKey:  publicKey,
		Extensions: template.Extensions,
	}, nil
}

func parseCertificateArtifact(artifact *certificateauthorityv1.CertificateAuthorityArtifact) (*stdx509.Certificate, error) {
	if artifact == nil {
		return nil, x509Err.Base().Errorf("x509 certificate artifact is required")
	}
	data := artifact.GetData()
	switch artifact.GetFormat() {
	case FormatCertificateDER:
	case FormatCertificatePEM:
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, x509Err.Base().Errorf("invalid x509 PEM certificate")
		}
		data = block.Bytes
	default:
		return nil, x509Err.Base().Errorf("unsupported x509 certificate format %q", artifact.GetFormat())
	}
	cert, err := stdx509.ParseCertificate(data)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "parse x509 certificate")
	}
	return cert, nil
}

func parseRequestArtifact(artifact *certificateauthorityv1.CertificateAuthorityArtifact) (*stdx509.CertificateRequest, error) {
	return parseRequestArtifactWith(artifact, stdx509.ParseCertificateRequest)
}

func parseRequestArtifactWith(artifact *certificateauthorityv1.CertificateAuthorityArtifact, parse func([]byte) (*stdx509.CertificateRequest, error)) (*stdx509.CertificateRequest, error) {
	if artifact == nil {
		return nil, x509Err.Base().Errorf("x509 signing request artifact is required")
	}
	data := artifact.GetData()
	switch artifact.GetFormat() {
	case FormatRequestDER:
	case FormatRequestPEM:
		block, rest := pem.Decode(data)
		if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") || len(bytes.TrimSpace(rest)) != 0 {
			return nil, x509Err.Base().Errorf("invalid PKCS#10 PEM request")
		}
		data = block.Bytes
	default:
		return nil, x509Err.Base().Errorf("unsupported x509 signing request format %q", artifact.GetFormat())
	}
	csr, err := parse(data)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "parse PKCS#10 request")
	}
	return csr, nil
}

func certificateModel(cert *stdx509.Certificate, chain []*certificateauthorityv1.CertificateAuthorityArtifact, issuance *certificatev1.CertificateIssuanceMetadata, authority *certificatev1.CertificateAuthorityMetadata) (*certificatev1.Certificate, error) {
	partitionID := ""
	if issuance != nil {
		partitionID = issuance.GetPartitionIdentifier()
	}
	metadata, err := anypb.New(&x509v1.CertificateMetadata{
		SerialNumber:        cert.SerialNumber.Bytes(),
		IsCa:                cert.IsCA,
		PartitionIdentifier: partitionID,
		SignatureAlgorithm:  signatureAlgorithmToProto(cert.SignatureAlgorithm),
		KeyUsages:           keyUsagesFromStd(cert.KeyUsage),
		ExtendedKeyUsages:   extKeyUsagesFromStd(cert.ExtKeyUsage),
	})
	if err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256(cert.Raw)
	display := cert.Subject.CommonName
	if display == "" {
		display = cert.Subject.String()
	}
	return &certificatev1.Certificate{
		ProviderId:        ID.String(),
		ProviderMetadata:  metadata,
		CertificateChain:  chain,
		FingerprintSha256: fingerprint[:],
		DisplayName:       display,
		SerialDisplay:     cert.SerialNumber.String(),
		SubjectDisplay:    cert.Subject.String(),
		IssuerDisplay:     cert.Issuer.String(),
		NotBefore:         timestamppb.New(cert.NotBefore),
		NotAfter:          timestamppb.New(cert.NotAfter),
		IssuanceMetadata:  issuance,
		AuthorityMetadata: authority,
	}, nil
}

func samePublicKey(first, second any) bool {
	firstDER, firstErr := stdx509.MarshalPKIXPublicKey(first)
	secondDER, secondErr := stdx509.MarshalPKIXPublicKey(second)
	return firstErr == nil && secondErr == nil && bytes.Equal(firstDER, secondDER)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 159)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "generate x509 serial")
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}
