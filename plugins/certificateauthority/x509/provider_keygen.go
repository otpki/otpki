package x509

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/asn1"

	"connectrpc.com/connect/v2"

	x509lib "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/crmf"
	"github.com/otpki/otpki-pkg/pkiutil"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"github.com/otpki/otpki/pkg/localhelpers"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"golang.org/x/crypto/cryptobyte"
	cryptobyteASN1 "golang.org/x/crypto/cryptobyte/asn1"
)

// PrepareServerKeygenRequest preserves the requested identity using the generated key.
func (*Provider) PrepareServerKeygenRequest(ctx context.Context, request *sdk.ServerKeygenRequest) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	if request == nil {
		return nil, x509Err.Base().Errorf("server key generation request is required")
	}
	if artifact := request.SigningRequest; artifact != nil {
		switch request.Protocol {
		case certificatePB.IssuingProtocol_ISSUING_PROTOCOL_EST:
			return ResignESTServerKeygenRequest(artifact, request.Signer)
		case certificatePB.IssuingProtocol_ISSUING_PROTOCOL_CMP:
			return ResignCMPServerKeygenRequest(artifact, request.Signer)
		default:
			return ResignCertificateRequest(ctx, artifact, request.Signer)
		}
	}
	entityConfig := &x509v1.EndEntityConfig{}
	if config := request.EndEntity.GetProviderConfig(); config != nil {
		if err := config.UnmarshalTo(entityConfig); err != nil {
			return nil, x509Err.Code(connect.CodeInvalidArgument).Wrapf(ctx, err, "unmarshaling end entity provider config")
		}
	}
	return SigningRequestForEndEntity(ctx, entityConfig, request.Signer)
}

// ResignCertificateRequest re-signs a PKCS#10 signing request with a new key,
// preserving the requested subject and extensions. It is used for server-side
// key generation, where the caller supplies the request shape but not the key.
func ResignCertificateRequest(_ context.Context, artifact *certificateauthorityv1.CertificateAuthorityArtifact, signer crypto.Signer) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	if artifact == nil || signer == nil {
		return nil, x509Err.Base().Errorf("x509 signing request and signer are required")
	}
	csr, err := parseRequestArtifact(artifact)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, x509Err.Base().Wrap(err)
	}
	return signCertificateRequestTemplate(csr, signer)
}

// ParseESTServerKeygenRequest parses the request as a template. RFC 7030
// section 4.4.1 requires ignoring the client's public key and signature.
func ParseESTServerKeygenRequest(der []byte) (*x509lib.CertificateRequest, error) {
	input := cryptobyte.String(der)
	var request, info, version, subject, keyInfo, signatureAlgorithm, signature cryptobyte.String
	var publicKey asn1.BitString
	if !input.ReadASN1(&request, cryptobyteASN1.SEQUENCE) || !input.Empty() ||
		!request.ReadASN1(&info, cryptobyteASN1.SEQUENCE) ||
		!request.ReadASN1Element(&signatureAlgorithm, cryptobyteASN1.SEQUENCE) ||
		!request.ReadASN1Element(&signature, cryptobyteASN1.BIT_STRING) || !request.Empty() ||
		!info.ReadASN1Element(&version, cryptobyteASN1.INTEGER) ||
		!info.ReadASN1Element(&subject, cryptobyteASN1.SEQUENCE) ||
		!info.ReadASN1(&keyInfo, cryptobyteASN1.SEQUENCE) ||
		!keyInfo.SkipASN1(cryptobyteASN1.SEQUENCE) || !keyInfo.ReadASN1BitString(&publicKey) || !keyInfo.Empty() {
		return nil, x509Err.Base().Errorf("invalid EST server key generation request")
	}

	// An unrecognized placeholder key algorithm lets the X.509 parser validate
	// the subject and extensions without interpreting the caller's key values.
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cryptobyteASN1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cryptobyteASN1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddBytes(version)
			b.AddBytes(subject)
			b.AddASN1(cryptobyteASN1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cryptobyteASN1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{0, 0})
				})
				b.AddASN1BitString(nil)
			})
			b.AddBytes(info)
		})
		b.AddBytes(signatureAlgorithm)
		b.AddBytes(signature)
	})
	template, err := b.Bytes()
	if err != nil {
		return nil, err
	}
	csr, err := x509lib.ParseCertificateRequest(template)
	if err != nil {
		return nil, err
	}
	csr.Raw = der
	return csr, nil
}

// ResignESTServerKeygenRequest signs an EST request template with the new key.
func ResignESTServerKeygenRequest(artifact *certificateauthorityv1.CertificateAuthorityArtifact, signer crypto.Signer) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	if artifact == nil || signer == nil {
		return nil, x509Err.Base().Errorf("x509 signing request and signer are required")
	}
	csr, err := parseRequestArtifactWith(artifact, ParseESTServerKeygenRequest)
	if err != nil {
		return nil, err
	}
	return signCertificateRequestTemplate(csr, signer)
}

func signCertificateRequestTemplate(csr *x509lib.CertificateRequest, signer crypto.Signer) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	csr.ExtraExtensions = csr.Extensions
	csr.SignatureAlgorithm = 0
	der, err := x509lib.CreateCertificateRequest(rand.Reader, csr, signer)
	if err != nil {
		return nil, x509Err.Base().Wrap(err)
	}
	return &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: der}, nil
}

// SigningRequestForEndEntity builds a PKCS#10 signing request from an end
// entity's provider configuration (subject DN and SANs), signed by the given
// key. It is used for server-side key generation when no request artifact was
// supplied.
func SigningRequestForEndEntity(_ context.Context, entityConfig *x509v1.EndEntityConfig, signer crypto.Signer) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	if entityConfig == nil || signer == nil {
		return nil, x509Err.Base().Errorf("x509 end entity config and signer are required")
	}
	template := &x509lib.CertificateRequest{
		Subject: localhelpers.SubjectDNAttributesToPKIX(entityConfig.GetSubjectDnAttributes(), nil, nil),
	}
	if sanAttrs := entityConfig.GetSubjectAlternativeNameAttributes(); len(sanAttrs) > 0 {
		sanExt, err := buildSubjectAltNameExtension(sanAttrs, false)
		if err != nil {
			return nil, err
		}
		if sanExt != nil {
			template.ExtraExtensions = append(template.ExtraExtensions, *sanExt)
		}
	}
	der, err := x509lib.CreateCertificateRequest(rand.Reader, template, signer)
	if err != nil {
		return nil, x509Err.Base().Wrap(err)
	}
	return &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatRequestDER, Data: der}, nil
}

// ResignCMPServerKeygenRequest preserves a CRMF template while replacing the
// absent public key with the key generated by core.
func ResignCMPServerKeygenRequest(artifact *certificateauthorityv1.CertificateAuthorityArtifact, signer crypto.Signer) (*certificateauthorityv1.CertificateAuthorityArtifact, error) {
	if artifact == nil || artifact.Format != FormatRequestCRMFDER || signer == nil {
		return nil, x509Err.Base().Errorf("CMP CRMF template and generated key are required")
	}
	messages, err := crmf.UnmarshalCertReqMessagesWithRaw(artifact.Data)
	if err != nil || len(messages) != 1 {
		return nil, x509Err.Base().Errorf("expected one CMP key generation template")
	}
	request := messages[0]
	if request.CertReq.CertTemplate.PublicKey.SubjectPublicKey.BitLength != 0 || len(request.CertReq.CertTemplate.PublicKey.SubjectPublicKey.Bytes) != 0 || len(request.Popo.FullBytes) != 0 {
		return nil, x509Err.Base().Errorf("CMP key generation requires an empty public key and no POP")
	}
	preferred := request.CertReq.CertTemplate.PublicKey.Algorithm
	request.CertReq.CertTemplate.PublicKey, err = pkiutil.SubjectPublicKeyInfoFromPublicKey(signer.Public())
	if err != nil {
		return nil, err
	}
	actual := request.CertReq.CertTemplate.PublicKey.Algorithm
	if len(preferred.Algorithm) > 0 && (!preferred.Algorithm.Equal(actual.Algorithm) || (len(preferred.Parameters.FullBytes) > 0 && !bytes.Equal(preferred.Parameters.FullBytes, actual.Parameters.FullBytes))) {
		return nil, x509Err.Base().Errorf("requested key algorithm does not match the alias key type")
	}
	csr, err := certReqMsgToCSR(request)
	if err != nil {
		return nil, err
	}
	return signCertificateRequestTemplate(csr, signer)
}
