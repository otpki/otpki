package cmc

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	"github.com/smallstep/pkcs7"
)

// ResponseBuilder assembles a Full PKI Response for a parsed request.
type ResponseBuilder struct {
	req      *Request
	controls []TaggedAttribute
	content  []TaggedContentInfo
	otherMsg []OtherMsg
	crls     [][]byte

	transactionID  *int64
	recipientNonce []byte
}

// NewResponseBuilder creates a builder for a response to req. It
// automatically queues the required response controls:
//   - cmcTransactionId echoing the request's transaction ID,
//   - cmcRecipientNonce echoing the request's cmcSenderNonce.
//
// cmcSenderNonce is not generated automatically; call AddSenderNonce if the
// protocol needs a fresh nonce in the response.
func NewResponseBuilder(req *Request) (*ResponseBuilder, error) {
	b := &ResponseBuilder{req: req}
	if req == nil || req.PKIData == nil {
		return b, nil
	}
	if id, err := req.TransactionID(); err != nil {
		return nil, err
	} else if id != 0 {
		b.transactionID = &id
	}
	if nonce, err := req.SenderNonce(); err != nil {
		return nil, err
	} else if len(nonce) > 0 {
		b.recipientNonce = nonce
	}
	return b, nil
}

// AddAttribute appends a control to the response controlSequence. Values must
// be complete DER encodings.
func (b *ResponseBuilder) AddAttribute(bodyPartID BodyPartID, attrType asn1.ObjectIdentifier, values ...[]byte) {
	b.controls = append(b.controls, NewAttribute(bodyPartID, attrType, values...))
}

// AddAttributeTyped marshals value and appends it as a single-valued control.
func (b *ResponseBuilder) AddAttributeTyped(bodyPartID BodyPartID, attrType asn1.ObjectIdentifier, value any) error {
	der, err := asn1.Marshal(value)
	if err != nil {
		return err
	}
	b.AddAttribute(bodyPartID, attrType, der)
	return nil
}

// AddSenderNonce adds a cmcSenderNonce control to the response.
func (b *ResponseBuilder) AddSenderNonce(nonce []byte) error {
	der, err := asn1.Marshal(nonce)
	if err != nil {
		return err
	}
	b.AddAttribute(0, oids.OidCMCSenderNonce, der)
	return nil
}

// NewStatusInfo builds a CMCStatusInfo value. bodyList must contain at least
// one BodyPartID; pass nil to refer to the whole request (bodyPartID 0).
// pendInfo should be set only with StatusPending; failInfo only with
// StatusFailed.
func NewStatusInfo(status CMCStatus, bodyList []BodyPartID, statusString string, failInfo *CMCFailInfo, pendInfo *PendInfo) CMCStatusInfo {
	if len(bodyList) == 0 {
		bodyList = []BodyPartID{0}
	}
	info := CMCStatusInfo{
		CMCStatus:    status,
		BodyList:     BodyPartList(bodyList),
		StatusString: statusString,
	}
	switch {
	case pendInfo != nil:
		// pendInfo is the untagged SEQUENCE alternative of the otherInfo
		// CHOICE.
		info.OtherInfo = asn1.RawValue{FullBytes: mustMarshal(*pendInfo)}
	case failInfo != nil:
		info.OtherInfo = asn1.RawValue{FullBytes: mustMarshal(int(*failInfo))}
	}
	return info
}

// AddStatus appends a cmcStatusInfo control.
func (b *ResponseBuilder) AddStatus(status CMCStatus, bodyList []BodyPartID, statusString string, failInfo *CMCFailInfo, pendInfo *PendInfo) error {
	return b.AddStatusAt(0, status, bodyList, statusString, failInfo, pendInfo)
}

// AddStatusAt appends a cmcStatusInfo control at a specific attribute
// bodyPartID.
func (b *ResponseBuilder) AddStatusAt(bodyPartID BodyPartID, status CMCStatus, bodyList []BodyPartID, statusString string, failInfo *CMCFailInfo, pendInfo *PendInfo) error {
	return b.AddAttributeTyped(bodyPartID, oids.OidCMCStatusInfo, NewStatusInfo(status, bodyList, statusString, failInfo, pendInfo))
}

// AddStatusV2 appends a cmcStatusInfoV2 control. bodyPath must contain at
// least one BodyPartReference.
func (b *ResponseBuilder) AddStatusV2(status CMCStatus, bodyPath []asn1.RawValue, statusString string, otherInfo asn1.RawValue) error {
	info := CMCStatusInfoV2{
		CMCStatus:    status,
		BodyList:     bodyPath,
		StatusString: statusString,
		OtherInfo:    otherInfo,
	}
	return b.AddAttributeTyped(0, oids.OidCMCStatusInfoV2, info)
}

// AddStatusV2At appends an Extended CMC Status Info control using BodyPartID
// references. An empty bodyList refers to the whole request (bodyPartID 0).
func (b *ResponseBuilder) AddStatusV2At(bodyPartID BodyPartID, status CMCStatus, bodyList []BodyPartID, statusString string, failInfo *CMCFailInfo, pendInfo *PendInfo) error {
	if len(bodyList) == 0 {
		bodyList = []BodyPartID{0}
	}
	refs := make([]asn1.RawValue, 0, len(bodyList))
	for _, id := range bodyList {
		der, err := asn1.Marshal(int64(id))
		if err != nil {
			return err
		}
		refs = append(refs, asn1.RawValue{FullBytes: der})
	}
	info := CMCStatusInfoV2{CMCStatus: status, BodyList: refs, StatusString: statusString}
	switch {
	case pendInfo != nil:
		info.OtherInfo = PendInfoOtherInfo(*pendInfo)
	case failInfo != nil:
		info.OtherInfo = FailInfoOtherInfo(*failInfo)
	}
	return b.AddAttributeTyped(bodyPartID, oids.OidCMCStatusInfoV2, info)
}

// FailInfoOtherInfo builds the OtherInfo raw value carrying a CMCFailInfo
// (the bare-INTEGER alternative of the otherInfo CHOICE).
func FailInfoOtherInfo(failInfo CMCFailInfo) asn1.RawValue {
	return asn1.RawValue{FullBytes: mustMarshal(int(failInfo))}
}

// PendInfoOtherInfo builds the OtherInfo raw value carrying a PendInfo (the
// untagged SEQUENCE alternative of the otherInfo CHOICE).
func PendInfoOtherInfo(p PendInfo) asn1.RawValue {
	return asn1.RawValue{FullBytes: mustMarshal(p)}
}

// ExtendedFailInfoOtherInfo builds the OtherInfo raw value carrying an
// extendedFailInfo (the [1] IMPLICIT alternative of the CMCStatusInfoV2
// otherInfo CHOICE).
func ExtendedFailInfoOtherInfo(failInfoOID asn1.ObjectIdentifier, failInfoValue []byte) asn1.RawValue {
	inner := mustMarshal(struct {
		FailInfoOID   asn1.ObjectIdentifier
		FailInfoValue asn1.RawValue
	}{failInfoOID, asn1.RawValue{FullBytes: failInfoValue}})
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(inner, &seq); err != nil {
		return asn1.RawValue{FullBytes: inner}
	}
	return asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true,
		Bytes: seq.Bytes,
	}
}

// AddSuccess adds a cmcStatusInfo control reporting success for the given
// request body parts (empty = the whole request).
func (b *ResponseBuilder) AddSuccess(bodyList ...BodyPartID) error {
	return b.AddStatus(StatusSuccess, bodyList, "", nil, nil)
}

// AddPending adds a cmcStatusInfo control reporting pending with the supplied
// pendInfo token and suggested return time.
func (b *ResponseBuilder) AddPending(token []byte, returnTime time.Time, statusString string, bodyList ...BodyPartID) error {
	return b.AddStatus(StatusPending, bodyList, statusString, nil, &PendInfo{
		PendToken: token,
		PendTime:  returnTime.UTC(),
	})
}

// AddFailed adds a cmcStatusInfo control reporting failure with the given
// failInfo code.
func (b *ResponseBuilder) AddFailed(failInfo CMCFailInfo, bodyList []BodyPartID, statusString string) error {
	return b.AddStatus(StatusFailed, bodyList, statusString, &failInfo, nil)
}

// AddContentInfo appends a TaggedContentInfo (certificate, CRL, or nested CMS
// object) to the response cmsSequence. value is the complete DER encoding of
// the embedded ContentInfo or object.
func (b *ResponseBuilder) AddContentInfo(bodyPartID BodyPartID, contentInfo []byte) {
	b.content = append(b.content, TaggedContentInfo{
		BodyPartID:  bodyPartID,
		ContentInfo: asn1.RawValue{FullBytes: contentInfo},
	})
}

// AddOtherMsg appends an otherMsgSequence entry.
func (b *ResponseBuilder) AddOtherMsg(bodyPartID BodyPartID, msgType asn1.ObjectIdentifier, value any) error {
	v, err := asn1.Marshal(value)
	if err != nil {
		return err
	}
	b.otherMsg = append(b.otherMsg, OtherMsg{
		BodyPartID:    bodyPartID,
		OtherMsgType:  msgType,
		OtherMsgValue: asn1.RawValue{FullBytes: v},
	})
	return nil
}

// marshalControls produces the final controlSequence, prepending the
// transaction ID and recipient nonce echoes.
func (b *ResponseBuilder) marshalControls() ([]TaggedAttribute, error) {
	var controls []TaggedAttribute
	if b.transactionID != nil {
		v, err := asn1.Marshal(*b.transactionID)
		if err != nil {
			return nil, err
		}
		controls = append(controls, NewAttribute(0, oids.OidCMCTransactionID, v))
	}
	if b.recipientNonce != nil {
		v, err := asn1.Marshal(b.recipientNonce)
		if err != nil {
			return nil, err
		}
		controls = append(controls, NewAttribute(0, oids.OidCMCRecipientNonce, v))
	}
	controls = append(controls, b.controls...)
	return controls, nil
}

// PKIResponse builds the response body.
func (b *ResponseBuilder) PKIResponse() (*PKIResponse, error) {
	controls, err := b.marshalControls()
	if err != nil {
		return nil, err
	}
	return &PKIResponse{
		ControlSequence:  controls,
		CmsSequence:      b.content,
		OtherMsgSequence: b.otherMsg,
	}, nil
}

// BuildPKIResponse returns the DER encoding of the bare PKIResponse body.
func (b *ResponseBuilder) BuildPKIResponse() ([]byte, error) {
	resp, err := b.PKIResponse()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(*resp)
}

// AddCRL queues a DER-encoded certificate revocation list for the crls field
// of the response SignedData (used by the cmcGetCRL control, RFC 10002
// Section 6.10).
func (b *ResponseBuilder) AddCRL(crlDER []byte) error {
	var cl pkix.CertificateList
	if _, err := asn1.Unmarshal(crlDER, &cl); err != nil {
		return errInvalid("unmarshaling CRL for response", err)
	}
	b.crls = append(b.crls, append([]byte(nil), crlDER...))
	return nil
}

// BuildSignedData builds a Full PKI Response: a CMS SignedData ContentInfo
// whose eContent is the PKIResponse with eContentType id-cct-PKIResponse.
//
// signer is the response signing key (normally the CA or an RA key) and
// signerCert its certificate. extraCerts carries certificates to embed in the
// SignedData certificate set (the issued leaf, chain members, etc.).
func (b *ResponseBuilder) BuildSignedData(signer crypto.Signer, signerCert *x509.Certificate, signerChain []*x509.Certificate, extraCerts ...*x509.Certificate) ([]byte, error) {
	body, err := b.BuildPKIResponse()
	if err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSignedData(body)
	if err != nil {
		return nil, err
	}
	// A Full PKI Response uses id-cct-PKIResponse rather than id-data, and a
	// SignedData version of 3 (non-data content and subjectKeyIdentifier sid
	// are allowed).
	sd.GetSignedData().ContentInfo.ContentType = oids.OidCTPKIResponse
	sd.GetSignedData().Version = 3
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	signerStdCert, err := signerCert.ToStdX509()
	if err != nil {
		return nil, err
	}
	signerStdChain, err := x509.ConvertChainToStdX509(signerChain)
	if err != nil {
		return nil, err
	}
	extraStdCerts, err := x509.ConvertChainToStdX509(extraCerts)
	if err != nil {
		return nil, err
	}
	for _, c := range extraStdCerts {
		sd.AddCertificate(c)
	}
	for _, crlDER := range b.crls {
		var cl pkix.CertificateList
		if _, err := asn1.Unmarshal(crlDER, &cl); err != nil {
			return nil, errInvalid("unmarshaling CRL for response", err)
		}
		sd.GetSignedData().CRLs = append(sd.GetSignedData().CRLs, cl)
	}
	if err := sd.AddSignerChain(signerStdCert, signer, signerStdChain, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return sd.Finish()
}

// ParseCertificateChain parses a slice of DER-encoded certificates.
func ParseCertificateChain(chainDER [][]byte) ([]*x509.Certificate, error) {
	out := make([]*x509.Certificate, 0, len(chainDER))
	for i, der := range chainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errInvalidf("parsing certificate chain element %d", i)
		}
		out = append(out, cert)
	}
	return out, nil
}

// BuildSignedDataDER is BuildSignedData with DER-encoded certificates, for
// callers holding raw chains (enrollment responses, CA stores) rather than
// parsed certificates.
func (b *ResponseBuilder) BuildSignedDataDER(signer crypto.Signer, signerCertDER []byte, signerChainDER [][]byte, extraCertDERs ...[]byte) ([]byte, error) {
	signerCert, err := x509.ParseCertificate(signerCertDER)
	if err != nil {
		return nil, errInvalid("parsing response signer certificate", err)
	}
	chain, err := ParseCertificateChain(signerChainDER)
	if err != nil {
		return nil, err
	}
	extras, err := ParseCertificateChain(extraCertDERs)
	if err != nil {
		return nil, err
	}
	return b.BuildSignedData(signer, signerCert, chain, extras...)
}

// BuildSimpleResponse encodes a Simple PKI Response: a degenerate CMS
// SignedData with no signers and no encapsulated content, carrying the
// requested certificates and CRLs in its certificate and CRL fields (RFC
// 10002 Section 4.4). It is the correct response when a request consists
// solely of getCert and/or getCRL controls.
func BuildSimpleResponse(certs, crls [][]byte) ([]byte, error) {
	var body []byte
	body = append(body, mustMarshal(1)...)
	body = append(body, 0x31, 0x00) // empty digestAlgorithms SET
	eci, err := asn1.Marshal(struct {
		EContentType asn1.ObjectIdentifier
	}{oids.OidContentTypeData})
	if err != nil {
		return nil, err
	}
	body = append(body, eci...)
	if len(certs) > 0 {
		var set []byte
		for _, c := range certs {
			set = append(set, c...)
		}
		tagged, err := appendTLV(0xa0, set)
		if err != nil {
			return nil, err
		}
		body = append(body, tagged...)
	}
	if len(crls) > 0 {
		var set []byte
		for _, c := range crls {
			set = append(set, c...)
		}
		tagged, err := appendTLV(0xa1, set)
		if err != nil {
			return nil, err
		}
		body = append(body, tagged...)
	}
	body = append(body, 0x31, 0x00) // empty signerInfos SET

	inner, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence,
		IsCompound: true, Bytes: body,
	})
	if err != nil {
		return nil, err
	}
	var signedData asn1.RawValue
	if _, err := asn1.Unmarshal(inner, &signedData); err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{
		ContentType: oids.OidContentTypeSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: signedData.FullBytes},
	})
}

// appendTLV encodes a DER TLV with the given single-octet tag identifier.
func appendTLV(tag byte, content []byte) ([]byte, error) {
	if tag&0x1f == 0x1f {
		return nil, errInvalidf("single-octet DER tag is required")
	}
	return asn1.Marshal(asn1.RawValue{
		Class: int(tag >> 6), Tag: int(tag & 0x1f),
		IsCompound: tag&0x20 != 0, Bytes: content,
	})
}

// IssuedCertHash computes the cmcIssuedCertHash value for a certificate.
// Microsoft clients expect SHA-1; pass crypto.SHA1 for compatibility.
func IssuedCertHash(certDER []byte, hash crypto.Hash) []byte {
	if hash == 0 {
		hash = crypto.SHA1
	}
	h := hash.New()
	h.Write(certDER)
	return h.Sum(nil)
}

// mustMarshal marshals v with encoding/asn1 and panics on failure; used only
// for statically valid values.
func mustMarshal(v any) []byte {
	der, err := asn1.Marshal(v)
	if err != nil {
		panic(err)
	}
	return der
}
