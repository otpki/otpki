package cmc

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
)

// ErrNoSigner indicates an envelope carries no signer information to verify.
var ErrNoSigner = errors.New("cmc: envelope has no signers")

// ErrNoAuthData indicates an envelope carries no AuthenticatedData to verify.
var ErrNoAuthData = errors.New("cmc: envelope is not AuthenticatedData")

// VerifyEnvelopeSignatures verifies the CMS SignedData envelope signature(s)
// of a request. Each SignerInfo is checked against the signer certificate
// located in the envelope's certificate set (or extraCerts), the
// messageDigest authenticated attribute is verified against the encapsulated
// PKIData, and the signature is verified over the appropriate input (the
// signedAttrs SET OF encoding when present, the content octets otherwise).
//
// When roots is non-nil each signer certificate must additionally chain to a
// root in the pool, with the envelope's certificates usable as intermediates.
// Pass nil to verify only the cryptographic signature.
//
// On success the verified signer certificates are returned in SignerInfo
// order. A signer using the key in a certification request has no certificate
// yet; its signature is verified against that request's public key and no
// certificate is returned for it. This proves key possession, not identity or
// authorization. Failures map to CMC failInfo badMessageCheck so responders can emit
// an appropriate cmcStatusInfo control.
func (r *Request) VerifyEnvelopeSignatures(roots *x509.CertPool, extraCerts ...*x509.Certificate) ([]*x509.Certificate, error) {
	if r.Envelope != EnvelopeSignedData || len(r.Signers) == 0 {
		return verifyEnvelopeSignatures(r.Envelope, r.RawPKIData, r.EContentType, r.Signers, r.Certificates, extraCerts, roots)
	}
	certs := append(append([]*x509.Certificate(nil), r.Certificates...), extraCerts...)
	verified := make([]*x509.Certificate, 0, len(r.Signers))
	for _, si := range r.Signers {
		if cert := findSignerCert(si, certs); cert != nil {
			got, err := verifyEnvelopeSignatures(r.Envelope, r.RawPKIData, r.EContentType, []SignerInfo{si}, r.Certificates, extraCerts, roots)
			if err != nil {
				return nil, err
			}
			verified = append(verified, got...)
			continue
		}
		if len(si.SubjectKeyIdentifier) == 0 || len(r.Signers) != 1 {
			return nil, badMessageCheck("no certificate found for envelope signer", nil)
		}
		pub, err := r.requestKeyForSigner(si.SubjectKeyIdentifier)
		if err != nil {
			return nil, err
		}
		if err := verifySignerSignature(si, r.RawPKIData, r.EContentType, pub); err != nil {
			return nil, err
		}
	}
	return verified, nil
}

var oidSubjectKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 14}

// requestKeyForSigner requires an exact, unambiguous SKI match in a contained
// certification request. A self-asserted SKI alone never authenticates a sender.
func (r *Request) requestKeyForSigner(ski []byte) (crypto.PublicKey, error) {
	var matched crypto.PublicKey
	for _, tr := range r.Requests {
		var pub crypto.PublicKey
		var extensions []pkix.Extension
		switch tr.Kind {
		case 0:
			csr, err := ParseCertificateRequest(tr.Request)
			if err != nil {
				return nil, badMessageCheck("invalid embedded certification request", err)
			}
			if err := csr.CheckSignature(); err != nil {
				return nil, badMessageCheck("invalid embedded certification request", err)
			}
			pub, extensions = csr.PublicKey, csr.Extensions
		case 1:
			msg, err := ParseCertReqMsg(tr.Request)
			if err != nil {
				return nil, badMessageCheck("invalid embedded CRMF request", err)
			}
			spki, err := msg.CertReq.CertTemplate.PublicKey.DER()
			if err != nil {
				return nil, badMessageCheck("invalid embedded CRMF public key", err)
			}
			pub, err = x509.ParsePKIXPublicKey(spki)
			if err != nil {
				return nil, badMessageCheck("invalid embedded CRMF public key", err)
			}
			extensions = msg.CertReq.CertTemplate.Extensions
		default:
			continue
		}
		for _, ext := range extensions {
			if !ext.Id.Equal(oidSubjectKeyIdentifier) {
				continue
			}
			var keyID []byte
			if rest, err := asn1.Unmarshal(ext.Value, &keyID); err != nil || len(rest) != 0 || len(keyID) == 0 {
				return nil, badMessageCheck("invalid request subject key identifier", err)
			}
			if bytes.Equal(keyID, ski) {
				if matched != nil {
					return nil, badMessageCheck("ambiguous request key signer identifier", nil)
				}
				matched = pub
			}
		}
	}
	if matched == nil {
		return nil, badMessageCheck("no request key matches envelope signer identifier", nil)
	}
	return matched, nil
}

// VerifyEnvelopeSignatures verifies the CMS SignedData envelope signature(s)
// of a response. It behaves identically to the Request method.
func (r *Response) VerifyEnvelopeSignatures(roots *x509.CertPool, extraCerts ...*x509.Certificate) ([]*x509.Certificate, error) {
	return verifyEnvelopeSignatures(r.Envelope, r.RawPKIResponse, r.EContentType, r.Signers, r.Certificates, extraCerts, roots)
}

// VerifyAuthenticatedDataMAC verifies the MAC of a CMS AuthenticatedData
// envelope using the caller-supplied MAC key (RFC 5652 Section 9.2). The key
// must be resolved by the caller — for example from the envelope's
// RecipientInfos via the appropriate key transport, agreement, KEK, or
// password mechanism; this package does not unwrap RecipientInfos.
//
// When authenticated attributes are present their DER SET OF encoding is the
// MAC input and the mandatory contentType and messageDigest attributes are
// verified against the encapsulated content first; otherwise the MAC covers
// the content octets directly.
//
// On success the request's origination is authenticated — callers may treat
// the envelope like a verified SignedData signature for authorization
// decisions (for example honoring cmcControlProcessed marks). A MAC mismatch
// maps to CMC failInfo authDataFail.
func (r *Request) VerifyAuthenticatedDataMAC(key []byte) error {
	return verifyAuthenticatedDataMAC(r.Authenticated, r.EContentType, key)
}

// VerifyAuthenticatedDataMAC verifies the CMS AuthenticatedData envelope MAC
// of a response. It behaves identically to the Request method.
func (r *Response) VerifyAuthenticatedDataMAC(key []byte) error {
	return verifyAuthenticatedDataMAC(r.Authenticated, r.EContentType, key)
}

// verifyAuthenticatedDataMAC is the shared AuthenticatedData verification
// path for requests and responses.
func verifyAuthenticatedDataMAC(ad *AuthenticatedDataInfo, eContentType asn1.ObjectIdentifier, key []byte) error {
	if ad == nil {
		return badMessageCheck("message is not wrapped in an AuthenticatedData envelope", ErrNoAuthData)
	}
	if len(key) == 0 {
		return badMessageCheck("no MAC key provided for AuthenticatedData verification", nil)
	}
	h, err := hmacHashForAlg(ad.MACAlgorithm)
	if err != nil {
		return badMessageCheck("unsupported AuthenticatedData MAC algorithm", err)
	}
	input := ad.Content
	if len(ad.AuthAttrInput) > 0 {
		// With authenticated attributes the MAC covers their DER SET OF
		// encoding, and the attributes must bind the content via
		// contentType and messageDigest (RFC 5652 Section 9.2).
		if ad.DigestAlgorithm == nil {
			return badMessageCheck("AuthenticatedData has authenticated attributes but no digestAlgorithm", nil)
		}
		if err := checkContentAttrs("authAttrs", ad.AuthAttrs, *ad.DigestAlgorithm, ad.Content, eContentType); err != nil {
			return err
		}
		input = ad.AuthAttrInput
	}
	mac := hmac.New(h.New, key)
	mac.Write(input)
	if !hmac.Equal(mac.Sum(nil), ad.MAC) {
		return &StatusError{Status: StatusFailed, FailInfo: FailAuthDataFail, Message: "AuthenticatedData MAC verification failed"}
	}
	return nil
}

func badMessageCheck(msg string, err error) error {
	return &StatusError{Status: StatusFailed, FailInfo: FailBadMessageCheck, Message: msg, Err: err}
}

// verifyEnvelopeSignatures is the shared SignedData verification path for
// requests and responses.
func verifyEnvelopeSignatures(env EnvelopeType, content []byte, eContentType asn1.ObjectIdentifier, signers []SignerInfo, certs, extraCerts []*x509.Certificate, roots *x509.CertPool) ([]*x509.Certificate, error) {
	if env != EnvelopeSignedData {
		return nil, badMessageCheck("message is not wrapped in a SignedData envelope", ErrNoSigner)
	}
	if len(signers) == 0 {
		return nil, badMessageCheck("SignedData carries no signerInfos", ErrNoSigner)
	}
	certs = append(append([]*x509.Certificate(nil), certs...), extraCerts...)

	verified := make([]*x509.Certificate, 0, len(signers))
	for _, si := range signers {
		cert := findSignerCert(si, certs)
		if cert == nil {
			return nil, badMessageCheck("no certificate found for envelope signer", nil)
		}

		if err := verifySignerSignature(si, content, eContentType, cert.PublicKey); err != nil {
			return nil, err
		}

		if roots != nil {
			intermediates := x509.NewCertPool()
			for _, c := range certs {
				if !c.Equal(cert) {
					intermediates.AddCert(c)
				}
			}
			if _, err := cert.Verify(x509.VerifyOptions{
				Roots:         roots,
				Intermediates: intermediates,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
				CurrentTime:   time.Now(),
			}); err != nil {
				return nil, badMessageCheck("envelope signer certificate is not trusted", err)
			}
		}
		verified = append(verified, cert)
	}
	return verified, nil
}

func verifySignerSignature(si SignerInfo, content []byte, eContentType asn1.ObjectIdentifier, pub crypto.PublicKey) error {
	signatureInput := content
	if len(si.AuthenticatedAttrs.FullBytes) > 0 {
		if err := checkContentAttrs("signedAttrs", si.AuthenticatedAttrs, si.DigestAlgorithm, content, eContentType); err != nil {
			return err
		}
		attrSet, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSet,
			IsCompound: true, Bytes: si.AuthenticatedAttrs.Bytes,
		})
		if err != nil {
			return badMessageCheck("re-encoding signedAttrs", err)
		}
		signatureInput = attrSet
	}
	if err := verifySignature(si.SignatureAlgorithm, signatureInput, si.Signature, pub); err != nil {
		return badMessageCheck("envelope signature verification failed", err)
	}
	return nil
}

// findSignerCert locates the certificate matching the SignerInfo sid:
// issuerAndSerialNumber compares issuer/serial; subjectKeyIdentifier compares
// the certificate's SKID extension.
func findSignerCert(si SignerInfo, certs []*x509.Certificate) *x509.Certificate {
	for _, cert := range certs {
		if len(si.SubjectKeyIdentifier) > 0 {
			if bytes.Equal(cert.SubjectKeyId, si.SubjectKeyIdentifier) {
				return cert
			}
			continue
		}
		if si.SerialNumber != nil && len(si.IssuerName.FullBytes) > 0 &&
			si.SerialNumber.Cmp(cert.SerialNumber) == 0 &&
			bytes.Equal(si.IssuerName.FullBytes, cert.RawIssuer) {
			return cert
		}
	}
	return nil
}

// signedAttrsAttribute is the CMS Attribute type used inside signedAttrs.
type signedAttrsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

// checkContentAttrs verifies the mandatory contentType and messageDigest
// attributes of a CMS signedAttrs or AuthenticatedData authAttrs set against
// the envelope's encapsulated content. label names the attribute set in
// error messages.
func checkContentAttrs(label string, attrs asn1.RawValue, digestAlg pkix.AlgorithmIdentifier, content []byte, eContentType asn1.ObjectIdentifier) error {
	rest := attrs.Bytes
	var gotContentType, gotMessageDigest bool
	for len(rest) > 0 {
		var attr signedAttrsAttribute
		var err error
		rest, err = asn1.Unmarshal(rest, &attr)
		if err != nil {
			return badMessageCheck("unmarshaling "+label, err)
		}
		switch {
		case attr.Type.Equal(oids.OidAttributeMessageDigest):
			var md []byte
			if _, err := asn1.Unmarshal(attr.Values.Bytes, &md); err != nil {
				return badMessageCheck("unmarshaling messageDigest attribute", err)
			}
			h, err := hashForAlg(digestAlg)
			if err != nil {
				return badMessageCheck("unsupported "+label+" digest algorithm", err)
			}
			if !bytes.Equal(digest(h, content), md) {
				return badMessageCheck("messageDigest attribute does not match content", nil)
			}
			gotMessageDigest = true
		case attr.Type.Equal(oids.OidAttributeContentType):
			var ct asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(attr.Values.Bytes, &ct); err != nil {
				return badMessageCheck("unmarshaling contentType attribute", err)
			}
			if !ct.Equal(eContentType) {
				return badMessageCheck("contentType attribute does not match encapsulated content", nil)
			}
			gotContentType = true
		}
	}
	if !gotMessageDigest {
		return badMessageCheck(label+" missing messageDigest", nil)
	}
	if !gotContentType {
		return badMessageCheck(label+" missing contentType", nil)
	}
	return nil
}
