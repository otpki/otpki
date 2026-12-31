package cmc

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"

	pkiutil "github.com/otpki/otpki-pkg/pkiutil"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
)

// EnvelopeType describes the CMS wrapper that carried a PKI message.
type EnvelopeType int

const (
	// EnvelopeNone means the bytes were a bare PKIData/PKIResponse with no CMS
	// encapsulation (used for embedded messages and by non-standard senders).
	EnvelopeNone EnvelopeType = iota
	// EnvelopeSignedData is a CMS SignedData wrapping the content.
	EnvelopeSignedData
	// EnvelopeAuthenticatedData is a CMS AuthenticatedData wrapping the
	// content; the MAC is exposed but not verified by the parser.
	EnvelopeAuthenticatedData
)

// SignerInfo is the parsed envelope signature metadata from a SignedData
// wrapper. The signature itself is not verified by ParseRequest; protocol
// layers authenticate the sender before acting on the request.
type SignerInfo struct {
	// IssuerName is the RawIssuer DER when the signer used
	// issuerAndSerialNumber.
	IssuerName asn1.RawValue
	// SerialNumber is set with IssuerName for issuerAndSerialNumber sid.
	SerialNumber *big.Int
	// SubjectKeyIdentifier is set when the signer used the subjectKeyIdentifier
	// sid form (RFC 10002 Section 3.2 requires it for self-signed requests).
	SubjectKeyIdentifier []byte
	// DigestAlgorithm and SignatureAlgorithm are the signerInfo algorithm
	// identifiers.
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignatureAlgorithm pkix.AlgorithmIdentifier
	// AuthenticatedAttrs is the raw [0] IMPLICIT signedAttrs encoding, when
	// present. Its Bytes are the concatenated Attribute encodings.
	AuthenticatedAttrs asn1.RawValue
	// Signature is the signerInfo signature value.
	Signature []byte
}

// AuthenticatedDataInfo exposes the MAC-related fields of an AuthenticatedData
// envelope for callers that need to verify origination authentication.
type AuthenticatedDataInfo struct {
	RecipientInfos asn1.RawValue
	MACAlgorithm   pkix.AlgorithmIdentifier
	// DigestAlgorithm is the message digest algorithm identifier ([1]
	// IMPLICIT). It is required when AuthAttrs carry a messageDigest
	// attribute (RFC 5652 Section 9.2); nil when the sender omitted it.
	DigestAlgorithm *pkix.AlgorithmIdentifier
	// AuthAttrs is the raw [2] IMPLICIT authenticated attributes encoding.
	AuthAttrs asn1.RawValue
	MAC       []byte
	// AuthAttrInput is the exact DER bytes the MAC was computed over when
	// authenticated attributes are present (the SET OF encoding), or nil when
	// the MAC covers the encapsulated content directly.
	AuthAttrInput []byte
	// Content is the encapsulated content that the MAC covers when AuthAttrs
	// are absent.
	Content []byte
}

// Request is a parsed CMC Full PKI Request (or an embedded PKIData).
type Request struct {
	// PKIData is the decoded request body.
	PKIData *PKIData
	// RawPKIData is the DER encoding of the PKIData.
	RawPKIData []byte
	// RawReqSequence is the DER encoding of the reqSequence field, required
	// verbatim for IdentityProof/IdentityProofV2 verification.
	RawReqSequence []byte
	// Envelope is the CMS wrapper type the request arrived in.
	Envelope EnvelopeType
	// EContentType is the encapsulated content type of a CMS envelope
	// (id-cct-PKIData for well-formed CMC requests).
	EContentType asn1.ObjectIdentifier
	// Certificates are the certificates carried in a SignedData envelope.
	// They are not verified.
	Certificates []*x509.Certificate
	// Signers are the SignerInfos of a SignedData envelope (unverified).
	Signers []SignerInfo
	// Authenticated is populated when the envelope is AuthenticatedData.
	Authenticated *AuthenticatedDataInfo
	// Requests are the decoded TaggedRequest elements of reqSequence.
	Requests []*TaggedRequest
}

// Response is a parsed Full PKI Response.
type Response struct {
	// PKIResponse is the decoded response body.
	PKIResponse *PKIResponse
	// RawPKIResponse is the DER encoding of the PKIResponse.
	RawPKIResponse []byte
	// Envelope is the CMS wrapper type the response arrived in.
	Envelope EnvelopeType
	// EContentType is the encapsulated content type of a CMS envelope
	// (id-cct-PKIResponse for well-formed CMC responses).
	EContentType asn1.ObjectIdentifier
	// Certificates are the certificates carried in the SignedData envelope.
	Certificates []*x509.Certificate
	// Signers are the SignerInfos of a SignedData envelope (unverified).
	Signers []SignerInfo
	// Authenticated is populated when the envelope is AuthenticatedData.
	Authenticated *AuthenticatedDataInfo
	// Controls are the parsed controlSequence tagged attributes.
	Controls []TaggedAttribute
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type encapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type signedDataEnvelope struct {
	Version          int
	DigestAlgorithms asn1.RawValue `asn1:"set"`
	EncapContentInfo encapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue `asn1:"set"`
}

type signerInfo struct {
	Version              int
	SID                  asn1.RawValue
	DigestAlgorithm      pkix.AlgorithmIdentifier
	AuthenticatedAttrs   asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm   pkix.AlgorithmIdentifier
	Signature            []byte
	UnauthenticatedAttrs asn1.RawValue `asn1:"optional,tag:1"`
}

type issuerAndSerial struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}

type authenticatedData struct {
	Version          int
	OriginatorInfo   asn1.RawValue `asn1:"optional,tag:0"`
	RecipientInfos   asn1.RawValue `asn1:"set"`
	MACAlgorithm     pkix.AlgorithmIdentifier
	DigestAlgorithm  asn1.RawValue `asn1:"optional,tag:1"`
	EncapContentInfo encapsulatedContentInfo
	AuthAttrs        asn1.RawValue `asn1:"optional,tag:2"`
	MAC              []byte
	UnauthAttrs      asn1.RawValue `asn1:"optional,tag:3"`
}

// ParseRequest parses a Full PKI Request. The input may be a DER-encoded CMS
// ContentInfo carrying SignedData or AuthenticatedData with an eContent type
// of id-cct-PKIData, or a bare DER-encoded PKIData (for embedded or
// non-standard requests such as Microsoft's WSTEP encapsulation).
func ParseRequest(der []byte) (*Request, error) {
	env, err := unwrapContent(der, oids.OidCTPKIData)
	if err != nil {
		return nil, err
	}
	econtent := env.Content
	pkData, err := parsePKIData(econtent)
	if err != nil {
		return nil, err
	}
	req := &Request{
		PKIData:       pkData,
		RawPKIData:    econtent,
		Envelope:      env.Kind,
		EContentType:  env.EContentType,
		Certificates:  env.Certificates,
		Signers:       env.Signers,
		Authenticated: env.AuthData,
	}
	if raw := rawSequenceField(econtent, 1); raw != nil {
		req.RawReqSequence = raw
	}
	for i := range pkData.ReqSequence {
		tr, err := parseTaggedRequest(pkData.ReqSequence[i])
		if err != nil {
			return nil, err
		}
		req.Requests = append(req.Requests, tr)
	}
	return req, nil
}

// ParseResponse parses a Full PKI Response (SignedData or AuthenticatedData
// wrapping id-cct-PKIResponse, or a bare PKIResponse).
func ParseResponse(der []byte) (*Response, error) {
	env, err := unwrapContent(der, oids.OidCTPKIResponse)
	if err != nil {
		return nil, err
	}
	econtent := env.Content
	resp := &PKIResponse{}
	if _, err := asn1.Unmarshal(econtent, resp); err != nil {
		return nil, errInvalid("unmarshaling PKIResponse", err)
	}
	return &Response{
		PKIResponse:    resp,
		RawPKIResponse: econtent,
		Envelope:       env.Kind,
		EContentType:   env.EContentType,
		Certificates:   env.Certificates,
		Signers:        env.Signers,
		Authenticated:  env.AuthData,
		Controls:       resp.ControlSequence,
	}, nil
}

type unwrappedContent struct {
	Kind         EnvelopeType
	Content      []byte
	EContentType asn1.ObjectIdentifier
	Certificates []*x509.Certificate
	Signers      []SignerInfo
	AuthData     *AuthenticatedDataInfo
}

// unwrapContent extracts the encapsulated content from a CMS envelope. The
// authenticated envelope types (SignedData, AuthenticatedData) must declare
// the expected eContentType — id-cct-PKIData for requests, id-cct-PKIResponse
// for responses — so a signature or MAC produced for another protocol's
// payload cannot be replayed as a CMC message. If the input is not a
// recognizable CMS ContentInfo it is returned as-is so callers can handle
// bare PKIData/PKIResponse bodies.
func unwrapContent(der []byte, want asn1.ObjectIdentifier) (*unwrappedContent, error) {
	var ci contentInfo
	if _, err := asn1.Unmarshal(der, &ci); err == nil && ci.ContentType != nil {
		switch {
		case ci.ContentType.Equal(oids.OidContentTypeSignedData):
			return unwrapSignedData(ci.Content.Bytes, want)
		case ci.ContentType.Equal(oids.OidContentTypeAuthenticatedData):
			return unwrapAuthenticatedData(ci.Content.Bytes, want)
		case ci.ContentType.Equal(oids.OidContentTypeEnvelopedData),
			ci.ContentType.Equal(oids.OidContentTypeAuthEnvelopedData):
			return nil, errInvalidf("encrypted CMC envelopes are not supported by this parser")
		case ci.ContentType.Equal(oids.OidCTPKIData), ci.ContentType.Equal(oids.OidCTPKIResponse),
			ci.ContentType.Equal(oids.OidContentTypeData):
			if !ci.ContentType.Equal(want) && !ci.ContentType.Equal(oids.OidContentTypeData) {
				return nil, errInvalidf("CMC ContentInfo %s does not carry %s", ci.ContentType, want)
			}
			// ContentInfo wrapping the body directly (no signature layer).
			content := ci.Content.Bytes
			if len(content) == 0 {
				return nil, errInvalidf("CMC ContentInfo %s has no content", ci.ContentType)
			}
			// Unwrap the OCTET STRING that encapsulates the content.
			var octets []byte
			if _, err := asn1.Unmarshal(content, &octets); err == nil {
				content = octets
			}
			return &unwrappedContent{Kind: EnvelopeNone, Content: content, EContentType: ci.ContentType}, nil
		}
	}
	// Not a CMS ContentInfo: assume a bare PKIData/PKIResponse body.
	return &unwrappedContent{Kind: EnvelopeNone, Content: der}, nil
}

func unwrapSignedData(signedDataDER []byte, want asn1.ObjectIdentifier) (*unwrappedContent, error) {
	var sd signedDataEnvelope
	if _, err := asn1.Unmarshal(signedDataDER, &sd); err != nil {
		return nil, errInvalid("unmarshaling SignedData", err)
	}
	if !sd.EncapContentInfo.EContentType.Equal(want) {
		return nil, errInvalidf("CMC SignedData eContentType %s is not %s", sd.EncapContentInfo.EContentType, want)
	}
	content := sd.EncapContentInfo.EContent.Bytes
	// The eContent is an OCTET STRING wrapping the PKI body.
	var octets []byte
	if _, err := asn1.Unmarshal(content, &octets); err == nil {
		content = octets
	}
	if len(content) == 0 {
		return nil, errInvalidf("CMC SignedData has no encapsulated content")
	}

	out := &unwrappedContent{Kind: EnvelopeSignedData, Content: content, EContentType: sd.EncapContentInfo.EContentType}

	if len(sd.Certificates.FullBytes) > 0 {
		// The certificates field is [0] IMPLICIT; its contents are a
		// concatenation of certificate (and extended/attribute cert) values.
		certsDER := sd.Certificates.Bytes
		for len(certsDER) > 0 {
			var raw asn1.RawValue
			rest, err := asn1.Unmarshal(certsDER, &raw)
			if err != nil {
				return nil, errInvalid("unmarshaling SignedData certificates", err)
			}
			if raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence {
				if cert, err := x509.ParseCertificate(raw.FullBytes); err == nil {
					out.Certificates = append(out.Certificates, cert)
				}
			}
			certsDER = rest
		}
	}

	signerDER := sd.SignerInfos.Bytes
	for len(signerDER) > 0 {
		var si signerInfo
		rest, err := asn1.Unmarshal(signerDER, &si)
		if err != nil {
			return nil, errInvalid("unmarshaling SignedData signerInfo", err)
		}
		parsed := SignerInfo{
			DigestAlgorithm:    si.DigestAlgorithm,
			SignatureAlgorithm: si.SignatureAlgorithm,
			AuthenticatedAttrs: si.AuthenticatedAttrs,
			Signature:          si.Signature,
		}
		if si.SID.Class == asn1.ClassContextSpecific && si.SID.Tag == 0 {
			parsed.SubjectKeyIdentifier = si.SID.Bytes
		} else {
			var ias issuerAndSerial
			if _, err := asn1.Unmarshal(si.SID.FullBytes, &ias); err == nil {
				parsed.IssuerName = ias.IssuerName
				parsed.SerialNumber = ias.SerialNumber
			}
		}
		out.Signers = append(out.Signers, parsed)
		signerDER = rest
	}
	return out, nil
}

func unwrapAuthenticatedData(authDataDER []byte, want asn1.ObjectIdentifier) (*unwrappedContent, error) {
	var ad authenticatedData
	if _, err := asn1.Unmarshal(authDataDER, &ad); err != nil {
		return nil, errInvalid("unmarshaling AuthenticatedData", err)
	}
	if !ad.EncapContentInfo.EContentType.Equal(want) {
		return nil, errInvalidf("CMC AuthenticatedData eContentType %s is not %s", ad.EncapContentInfo.EContentType, want)
	}
	content := ad.EncapContentInfo.EContent.Bytes
	var octets []byte
	if _, err := asn1.Unmarshal(content, &octets); err == nil {
		content = octets
	}
	if len(content) == 0 {
		return nil, errInvalidf("CMC AuthenticatedData has no encapsulated content")
	}
	info := &AuthenticatedDataInfo{
		RecipientInfos: ad.RecipientInfos,
		MACAlgorithm:   ad.MACAlgorithm,
		AuthAttrs:      ad.AuthAttrs,
		MAC:            ad.MAC,
		Content:        content,
	}
	if len(ad.DigestAlgorithm.FullBytes) > 0 {
		// IMPLICIT [1] carries the AlgorithmIdentifier contents without the
		// SEQUENCE wrapper; an EXPLICIT sender supplies the full SEQUENCE,
		// which parses directly.
		digestDER := ad.DigestAlgorithm.Bytes
		if len(digestDER) == 0 || digestDER[0] != 0x30 {
			var merr error
			digestDER, merr = asn1.Marshal(asn1.RawValue{
				Class: asn1.ClassUniversal, Tag: asn1.TagSequence,
				IsCompound: true, Bytes: ad.DigestAlgorithm.Bytes,
			})
			if merr != nil {
				return nil, errInvalid("re-encoding AuthenticatedData digestAlgorithm", merr)
			}
		}
		var digestAlg pkix.AlgorithmIdentifier
		if _, err := asn1.Unmarshal(digestDER, &digestAlg); err != nil {
			return nil, errInvalid("unmarshaling AuthenticatedData digestAlgorithm", err)
		}
		info.DigestAlgorithm = &digestAlg
	}
	if len(ad.AuthAttrs.FullBytes) > 0 {
		// With authenticated attributes the MAC input is the DER encoding of
		// the attributes as a SET OF (universal tag, not [2]).
		v, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSet,
			IsCompound: true, Bytes: ad.AuthAttrs.Bytes,
		})
		if err != nil {
			return nil, errInvalid("re-encoding AuthenticatedData authAttrs", err)
		}
		info.AuthAttrInput = v
	}
	return &unwrappedContent{Kind: EnvelopeAuthenticatedData, Content: content, AuthData: info, EContentType: ad.EncapContentInfo.EContentType}, nil
}

func parsePKIData(der []byte) (*PKIData, error) {
	pkData := &PKIData{}
	if _, err := asn1.Unmarshal(der, pkData); err != nil {
		return nil, errInvalid("unmarshaling PKIData", err)
	}
	for _, a := range pkData.ControlSequence {
		if !a.BodyPartID.Valid() {
			return nil, errInvalidf("control attribute has out-of-range bodyPartID %d", a.BodyPartID)
		}
	}
	for _, c := range pkData.CmsSequence {
		if !c.BodyPartID.Valid() {
			return nil, errInvalidf("cms content info has out-of-range bodyPartID %d", c.BodyPartID)
		}
	}
	for _, m := range pkData.OtherMsgSequence {
		if !m.BodyPartID.Valid() {
			return nil, errInvalidf("otherMsg has out-of-range bodyPartID %d", m.BodyPartID)
		}
	}
	return pkData, nil
}

// rawSequenceField returns the DER encoding of the idx'th field of the given
// SEQUENCE encoding, or nil if the input is not a SEQUENCE with that field.
func rawSequenceField(seqDER []byte, idx int) []byte {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(seqDER, &seq); err != nil || seq.Tag != asn1.TagSequence {
		return nil
	}
	contents := seq.Bytes
	for i := 0; i <= idx; i++ {
		var field asn1.RawValue
		rest, err := asn1.Unmarshal(contents, &field)
		if err != nil {
			return nil
		}
		if i == idx {
			return field.FullBytes
		}
		contents = rest
	}
	return nil
}

// parseTaggedRequest decodes one reqSequence element. The TaggedRequest CHOICE
// members are IMPLICIT-tagged per the CMC ASN.1 module: [0] wraps the contents
// of TaggedCertificationRequest, [1] the contents of CertReqMsg, and [2] the
// contents of the other-request SEQUENCE.
//
// Some senders (notably Microsoft) instead encode the inner SEQUENCE
// explicitly inside the tag, so both encodings are accepted.
func parseTaggedRequest(raw asn1.RawValue) (*TaggedRequest, error) {
	if raw.Class != asn1.ClassContextSpecific {
		return nil, errInvalidf("tagged request has unexpected tag class %d (tag %d)", raw.Class, raw.Tag)
	}
	tr := &TaggedRequest{Kind: raw.Tag, Raw: append([]byte(nil), raw.FullBytes...)}
	contents := raw.Bytes

	// checkBodyPartID enforces the BodyPartID ::= INTEGER(0..4294967295) range.
	checkBodyPartID := func(id int64) error {
		if id < 0 || id > BodyPartIDMax {
			return errInvalidf("tagged request has out-of-range bodyPartID %d", id)
		}
		return nil
	}

	switch raw.Tag {
	case 0:
		// [0] TaggedCertificationRequest. IMPLICIT form: contents are
		// bodyPartID INTEGER followed by the CertificationRequest SEQUENCE.
		// EXPLICIT form: contents are the full TaggedCertificationRequest
		// SEQUENCE.
		inner := contents
		if len(inner) > 0 && inner[0] == pkiutil.DerSequence {
			var seq asn1.RawValue
			if _, err := asn1.Unmarshal(inner, &seq); err == nil {
				inner = seq.Bytes
			}
		}
		var bodyPartID int64
		rest, err := asn1.Unmarshal(inner, &bodyPartID)
		if err != nil {
			return nil, errInvalid("unmarshaling tagged certification request", err)
		}
		if err := checkBodyPartID(bodyPartID); err != nil {
			return nil, err
		}
		var csr asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &csr); err != nil ||
			csr.Class != asn1.ClassUniversal || csr.Tag != asn1.TagSequence {
			return nil, errInvalidf("tagged certification request bodyPartID %d has no PKCS#10 certification request", bodyPartID)
		}
		if len(rest) != 0 {
			return nil, errInvalidf("tagged certification request bodyPartID %d has trailing data", bodyPartID)
		}
		tr.BodyPartID = BodyPartID(bodyPartID)
		tr.Request = csr.FullBytes
	case 1:
		// [1] CertReqMsg. IMPLICIT form holds the CertReqMsg contents (which
		// themselves start with the certReq SEQUENCE, so a leading SEQUENCE
		// alone cannot disambiguate). Explicit-style contents are a single
		// CertReqMsg SEQUENCE whose own first field is also a SEQUENCE.
		inner := contents
		explicit := false
		if len(inner) > 0 && inner[0] == pkiutil.DerSequence {
			var seq asn1.RawValue
			if rest, err := asn1.Unmarshal(inner, &seq); err == nil && len(rest) == 0 &&
				len(seq.Bytes) > 0 && seq.Bytes[0] == pkiutil.DerSequence {
				explicit = true
			}
		}
		if explicit {
			tr.Request = inner
		} else {
			der, err := asn1.Marshal(asn1.RawValue{
				Class: asn1.ClassUniversal, Tag: asn1.TagSequence,
				IsCompound: true, Bytes: inner,
			})
			if err != nil {
				return nil, errInvalid("re-encoding CRMF CertReqMsg", err)
			}
			tr.Request = der
		}
		var msg certReqMsgHeader
		if _, err := asn1.Unmarshal(tr.Request, &msg); err != nil {
			return nil, errInvalid("unmarshaling CRMF CertReqMsg", err)
		}
		var certReqID int64
		if _, err := asn1.Unmarshal(msg.CertReq.Bytes, &certReqID); err != nil {
			return nil, errInvalid("unmarshaling CRMF CertRequest id", err)
		}
		if err := checkBodyPartID(certReqID); err != nil {
			return nil, err
		}
		tr.BodyPartID = BodyPartID(certReqID)
	case 2:
		// [2] orm: SEQUENCE { bodyPartID, requestMessageType, requestMessageValue }
		inner := contents
		if len(inner) > 0 && inner[0] == pkiutil.DerSequence {
			var seq asn1.RawValue
			if _, err := asn1.Unmarshal(inner, &seq); err == nil {
				inner = seq.Bytes
			}
		}
		var bodyPartID int64
		rest, err := asn1.Unmarshal(inner, &bodyPartID)
		if err != nil {
			return nil, errInvalid("unmarshaling other request", err)
		}
		if err := checkBodyPartID(bodyPartID); err != nil {
			return nil, err
		}
		var msgType asn1.ObjectIdentifier
		rest, err = asn1.Unmarshal(rest, &msgType)
		if err != nil {
			return nil, errInvalid("unmarshaling other request type", err)
		}
		var value asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &value); err != nil {
			return nil, errInvalid("unmarshaling other request value", err)
		}
		if len(rest) != 0 {
			return nil, errInvalidf("other request bodyPartID %d has trailing data", bodyPartID)
		}
		tr.BodyPartID = BodyPartID(bodyPartID)
		tr.RequestType = msgType
		tr.Request = value.FullBytes
	default:
		return nil, errInvalidf("unsupported tagged request type %d", raw.Tag)
	}
	return tr, nil
}

// certReqMsgHeader carries the certReq field (a CertRequest SEQUENCE) of a
// CertReqMsg as a raw value; certReqId is its first element.
type certReqMsgHeader struct {
	CertReq asn1.RawValue
}
