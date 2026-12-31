package cmc

import (
	"bytes"
	"encoding/asn1"
	"time"

	"github.com/otpki/otpki-pkg/oids"
)

// EncodeTaggedAttributes marshals a controlSequence value (the SEQUENCE OF
// TaggedAttribute encoding) from attribute/value pairs.
func EncodeTaggedAttributes(attrs ...TaggedAttribute) ([]byte, error) {
	return asn1.Marshal(attrs)
}

// DecodeTaggedAttributes unmarshals a SEQUENCE OF TaggedAttribute encoding.
func DecodeTaggedAttributes(der []byte) ([]TaggedAttribute, error) {
	var attrs []TaggedAttribute
	if _, err := asn1.Unmarshal(der, &attrs); err != nil {
		return nil, errInvalid("unmarshaling tagged attributes", err)
	}
	return attrs, nil
}

// NewAttribute builds a TaggedAttribute carrying one or more pre-encoded
// attribute values (each value must be a complete DER encoding).
func NewAttribute(bodyPartID BodyPartID, attrType asn1.ObjectIdentifier, values ...[]byte) TaggedAttribute {
	var setBytes []byte
	for _, v := range values {
		setBytes = append(setBytes, v...)
	}
	return TaggedAttribute{
		BodyPartID: bodyPartID,
		AttrType:   attrType,
		AttrValues: asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSet,
			IsCompound: true, Bytes: setBytes,
		},
	}
}

// DecodeAttribute parses a TaggedAttribute's first value into out. It returns
// false without error when the attribute does not hold the expected type.
func DecodeAttribute(attr TaggedAttribute, wantType asn1.ObjectIdentifier, out any) (bool, error) {
	if !attr.AttrType.Equal(wantType) || len(attr.AttrValues.Bytes) == 0 {
		return false, nil
	}
	if _, err := asn1.Unmarshal(attr.AttrValues.Bytes, out); err != nil {
		return false, errInvalid("unmarshaling "+wantType.String()+" control value", err)
	}
	return true, nil
}

// Values returns the DER-encoded members of the attribute's SET OF
// attrValues.
func (a TaggedAttribute) Values() [][]byte {
	var out [][]byte
	// AttrValues holds the contents of the SET OF: a concatenation of
	// complete DER encodings.
	rest := a.AttrValues.Bytes
	for len(rest) > 0 {
		var v asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &v)
		if err != nil {
			return out
		}
		out = append(out, v.FullBytes)
	}
	return out
}

// ControlValues returns the raw encoded values of every controlSequence
// attribute with the given type OID.
func (r *Request) ControlValues(attrType asn1.ObjectIdentifier) [][]byte {
	return controlValues(r.PKIData.ControlSequence, attrType)
}

// ControlValues returns the raw encoded values of every controlSequence
// attribute with the given type OID.
func (r *Response) ControlValues(attrType asn1.ObjectIdentifier) [][]byte {
	return controlValues(r.PKIResponse.ControlSequence, attrType)
}

func controlValues(attrs []TaggedAttribute, attrType asn1.ObjectIdentifier) [][]byte {
	var out [][]byte
	for _, a := range attrs {
		if a.AttrType.Equal(attrType) {
			out = append(out, a.Values()...)
		}
	}
	return out
}

// ControlsByType returns all controlSequence attributes with the given OID.
func (r *Request) ControlsByType(attrType asn1.ObjectIdentifier) []TaggedAttribute {
	return controlsByType(r.PKIData.ControlSequence, attrType)
}

// ControlsByType returns all controlSequence attributes with the given OID.
func (r *Response) ControlsByType(attrType asn1.ObjectIdentifier) []TaggedAttribute {
	return controlsByType(r.PKIResponse.ControlSequence, attrType)
}

func controlsByType(attrs []TaggedAttribute, attrType asn1.ObjectIdentifier) []TaggedAttribute {
	var out []TaggedAttribute
	for _, a := range attrs {
		if a.AttrType.Equal(attrType) {
			out = append(out, a)
		}
	}
	return out
}

// TransactionID returns the cmcTransactionId control value, or 0 if absent.
// Duplicate transaction IDs cause a badRequest error.
func (r *Request) TransactionID() (int64, error) {
	vals := r.ControlValues(oids.OidCMCTransactionID)
	if len(vals) == 0 {
		return 0, nil
	}
	if len(vals) > 1 {
		return 0, errInvalidf("duplicate cmcTransactionId controls")
	}
	var id int64
	if _, err := asn1.Unmarshal(vals[0], &id); err != nil {
		return 0, errInvalid("unmarshaling cmcTransactionId", err)
	}
	return id, nil
}

// SenderNonce returns the cmcSenderNonce control value (empty if absent).
func (r *Request) SenderNonce() ([]byte, error) {
	vals := r.ControlValues(oids.OidCMCSenderNonce)
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, errInvalidf("duplicate cmcSenderNonce controls")
	}
	var nonce []byte
	if _, err := asn1.Unmarshal(vals[0], &nonce); err != nil {
		return nil, errInvalid("unmarshaling cmcSenderNonce", err)
	}
	return nonce, nil
}

// RecipientNonce returns the cmcRecipientNonce control value (empty if
// absent).
func (r *Request) RecipientNonce() ([]byte, error) {
	vals := r.ControlValues(oids.OidCMCRecipientNonce)
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, errInvalidf("duplicate cmcRecipientNonce controls")
	}
	var nonce []byte
	if _, err := asn1.Unmarshal(vals[0], &nonce); err != nil {
		return nil, errInvalid("unmarshaling cmcRecipientNonce", err)
	}
	return nonce, nil
}

// RegInfo returns the cmcRegInfo control values (raw UTF8 payloads).
func (r *Request) RegInfo() ([][]byte, error) {
	vals := r.ControlValues(oids.OidCMCRegInfo)
	out := make([][]byte, 0, len(vals))
	for _, v := range vals {
		var s []byte
		if _, err := asn1.Unmarshal(v, &s); err != nil {
			return nil, errInvalid("unmarshaling cmcRegInfo", err)
		}
		out = append(out, s)
	}
	return out, nil
}

// IdentityProof returns the cmcIdentityProof control value, or nil if absent.
func (r *Request) IdentityProof() ([]byte, error) {
	vals := r.ControlValues(oids.OidCMCIdentityProof)
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, errInvalidf("duplicate cmcIdentityProof controls")
	}
	var proof []byte
	if _, err := asn1.Unmarshal(vals[0], &proof); err != nil {
		return nil, errInvalid("unmarshaling cmcIdentityProof", err)
	}
	return proof, nil
}

// IdentityProofV2 returns the parsed cmcIdentityProofV2 control, or nil if
// absent.
func (r *Request) IdentityProofV2() (*IdentityProofV2, error) {
	vals := r.ControlValues(oids.OidCMCIdentityProofV2)
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, errInvalidf("duplicate cmcIdentityProofV2 controls")
	}
	var p IdentityProofV2
	if _, err := asn1.Unmarshal(vals[0], &p); err != nil {
		return nil, errInvalid("unmarshaling cmcIdentityProofV2", err)
	}
	return &p, nil
}

// QueryPending returns the pend token carried in a cmcQueryPending control,
// if present. When present, the client is polling for the status of a
// previously pended request and no new request body is needed. RFC 10002
// types this control as an OCTET STRING holding the pendToken.
func (r *Request) QueryPending() ([]byte, bool, error) {
	vals := r.ControlValues(oids.OidCMCQueryPending)
	if len(vals) == 0 {
		return nil, false, nil
	}
	if len(vals) > 1 {
		return nil, false, errInvalidf("duplicate cmcQueryPending controls")
	}
	var token []byte
	if _, err := asn1.Unmarshal(vals[0], &token); err != nil {
		return nil, false, errInvalid("unmarshaling cmcQueryPending", err)
	}
	return token, true, nil
}

// decodeGetCert parses a single cmcGetCert control value.
func decodeGetCert(der []byte) (GetCert, error) {
	var gc GetCert
	if _, err := asn1.Unmarshal(der, &gc); err != nil {
		return gc, errInvalid("unmarshaling cmcGetCert", err)
	}
	return gc, nil
}

// GetCert controls of a request, if any.
func (r *Request) GetCerts() ([]GetCert, error) {
	var out []GetCert
	for _, v := range r.ControlValues(oids.OidCMCGetCert) {
		gc, err := decodeGetCert(v)
		if err != nil {
			return nil, err
		}
		out = append(out, gc)
	}
	return out, nil
}

// GetCRLs returns the parsed cmcGetCRL controls of a request, if any.
func (r *Request) GetCRLs() ([]GetCRL, error) {
	var out []GetCRL
	for _, v := range r.ControlValues(oids.OidCMCGetCRL) {
		gc, err := decodeGetCRL(v)
		if err != nil {
			return nil, err
		}
		out = append(out, gc)
	}
	return out, nil
}

// decodeGetCRL parses a cmcGetCRL value. The optional fields are
// distinguished by tag rather than position: cRLName is a context-class
// GeneralName, time is a universal GeneralizedTime, and reasons a universal
// BIT STRING. Positional RawValue decoding would misattribute a time value
// to cRLName when the name is absent.
func decodeGetCRL(der []byte) (GetCRL, error) {
	var out GetCRL
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil || !seq.IsCompound || seq.Tag != asn1.TagSequence {
		return out, errInvalid("unmarshaling cmcGetCRL", err)
	}
	rest := seq.Bytes
	if len(rest) == 0 {
		return out, errInvalidf("cmcGetCRL has no issuerName")
	}
	rest, err := asn1.Unmarshal(rest, &out.IssuerName)
	if err != nil {
		return out, errInvalid("unmarshaling cmcGetCRL issuerName", err)
	}
	for len(rest) > 0 {
		var field asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &field)
		if err != nil {
			return out, errInvalid("unmarshaling cmcGetCRL optional field", err)
		}
		switch {
		case field.Class == asn1.ClassContextSpecific:
			out.CRLName = field
		case field.Class == asn1.ClassUniversal && field.Tag == asn1.TagGeneralizedTime:
			var t time.Time
			if _, err := asn1.Unmarshal(field.FullBytes, &t); err != nil {
				return out, errInvalid("unmarshaling cmcGetCRL time", err)
			}
			out.Time = t
		case field.Class == asn1.ClassUniversal && field.Tag == asn1.TagBitString:
			var bits asn1.BitString
			if _, err := asn1.Unmarshal(field.FullBytes, &bits); err != nil {
				return out, errInvalid("unmarshaling cmcGetCRL reasons", err)
			}
			out.Reasons = bits
		default:
			return out, errInvalidf("cmcGetCRL has unexpected field (class %d tag %d)", field.Class, field.Tag)
		}
	}
	return out, nil
}

// decodeRevokeRequest parses a single cmcRevokeRequest control value.
func decodeRevokeRequest(der []byte) (RevokeRequest, error) {
	var rr RevokeRequest
	if _, err := asn1.Unmarshal(der, &rr); err != nil {
		return rr, errInvalid("unmarshaling cmcRevokeRequest", err)
	}
	return rr, nil
}

// RevokeRequests returns the parsed cmcRevokeRequest controls.
func (r *Request) RevokeRequests() ([]RevokeRequest, error) {
	var out []RevokeRequest
	for _, v := range r.ControlValues(oids.OidCMCRevokeRequest) {
		rr, err := decodeRevokeRequest(v)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, nil
}

// EncryptedPOPs returns the parsed cmcEncryptedPOP controls.
func (r *Request) EncryptedPOPs() ([]EncryptedPOP, error) {
	var out []EncryptedPOP
	for _, v := range r.ControlValues(oids.OidCMCEncryptedPOP) {
		var ep EncryptedPOP
		if _, err := asn1.Unmarshal(v, &ep); err != nil {
			return nil, errInvalid("unmarshaling cmcEncryptedPOP", err)
		}
		out = append(out, ep)
	}
	return out, nil
}

// DecryptedPOPs returns the parsed cmcDecryptedPOP controls.
func (r *Request) DecryptedPOPs() ([]DecryptedPOP, error) {
	var out []DecryptedPOP
	for _, v := range r.ControlValues(oids.OidCMCDecryptedPOP) {
		var dp DecryptedPOP
		if _, err := asn1.Unmarshal(v, &dp); err != nil {
			return nil, errInvalid("unmarshaling cmcDecryptedPOP", err)
		}
		out = append(out, dp)
	}
	return out, nil
}

// LRAPOPWitnesses returns the LRA POP witnesses carried in
// cmcLraPopWitness controls.
func (r *Request) LRAPOPWitnesses() ([]LraPopWitness, error) {
	var out []LraPopWitness
	for _, v := range r.ControlValues(oids.OidCMCLRAPOPWitness) {
		var w LraPopWitness
		if _, err := asn1.Unmarshal(v, &w); err != nil {
			return nil, errInvalid("unmarshaling cmcLraPopWitness", err)
		}
		out = append(out, w)
	}
	return out, nil
}

// ConfirmCertAcceptance returns the parsed cmcConfirmCertAcceptance control,
// if present.
func (r *Request) ConfirmCertAcceptance() (*IssuerAndSerialNumber, error) {
	vals := r.ControlValues(oids.OidCMCConfirmCertAcceptance)
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > 1 {
		return nil, errInvalidf("duplicate cmcConfirmCertAcceptance controls")
	}
	id, err := decodeIssuerAndSerial(vals[0])
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// decodeIssuerAndSerial parses a cmcConfirmCertAcceptance control value.
func decodeIssuerAndSerial(der []byte) (IssuerAndSerialNumber, error) {
	var id IssuerAndSerialNumber
	if _, err := asn1.Unmarshal(der, &id); err != nil {
		return id, errInvalid("unmarshaling cmcConfirmCertAcceptance", err)
	}
	return id, nil
}

// TrustedAnchors returns the parsed cmcTrustedAnchors (PublishTrustAnchors)
// control, if present.
func (r *Request) TrustedAnchors() (*PublishTrustAnchors, error) {
	vals := r.ControlValues(oids.OidCMCTrustedAnchors)
	if len(vals) == 0 {
		return nil, nil
	}
	var p PublishTrustAnchors
	if _, err := asn1.Unmarshal(vals[0], &p); err != nil {
		return nil, errInvalid("unmarshaling cmcTrustedAnchors", err)
	}
	return &p, nil
}

// Identification returns the parsed cmcIdentification control values (UTF8
// strings).
func (r *Request) Identification() ([]string, error) {
	var out []string
	for _, v := range r.ControlValues(oids.OidCMCIdentification) {
		var s string
		if _, err := asn1.Unmarshal(v, &s); err != nil {
			return nil, errInvalid("unmarshaling cmcIdentification", err)
		}
		out = append(out, s)
	}
	return out, nil
}

// DataReturn returns the parsed cmcDataReturn control values (opaque
// OCTET STRINGs).
func (r *Request) DataReturn() ([][]byte, error) {
	var out [][]byte
	for _, v := range r.ControlValues(oids.OidCMCDataReturn) {
		var s []byte
		if _, err := asn1.Unmarshal(v, &s); err != nil {
			return nil, errInvalid("unmarshaling cmcDataReturn", err)
		}
		out = append(out, s)
	}
	return out, nil
}

// PopLinkWitness returns the parsed cmcPopLinkWitness control values (OCTET
// STRINGs).
func (r *Request) PopLinkWitness() ([][]byte, error) {
	var out [][]byte
	for _, v := range r.ControlValues(oids.OidCMCPopLinkWitness) {
		var s []byte
		if _, err := asn1.Unmarshal(v, &s); err != nil {
			return nil, errInvalid("unmarshaling cmcPopLinkWitness", err)
		}
		out = append(out, s)
	}
	return out, nil
}

// BatchRequests returns the parsed cmcBatchRequests control values.
func (r *Request) BatchRequests() ([]BodyPartList, error) {
	var out []BodyPartList
	for _, v := range r.ControlValues(oids.OidCMCBatchRequests) {
		var l BodyPartList
		if _, err := asn1.Unmarshal(v, &l); err != nil {
			return nil, errInvalid("unmarshaling cmcBatchRequests", err)
		}
		out = append(out, l)
	}
	return out, nil
}

// AuthData returns the parsed cmcAuthData control values (BodyPartIDs).
func (r *Request) AuthData() ([]BodyPartID, error) {
	var out []BodyPartID
	for _, v := range r.ControlValues(oids.OidCMCAuthData) {
		var id int64
		if _, err := asn1.Unmarshal(v, &id); err != nil {
			return nil, errInvalid("unmarshaling cmcAuthData", err)
		}
		out = append(out, BodyPartID(id))
	}
	return out, nil
}

// StatusInfo returns the first cmcStatusInfo / cmcStatusInfoV2 control of a
// response. V2 controls are returned as *CMCStatusInfoV2, V1 as
// *CMCStatusInfo.
func (r *Response) StatusInfo() (any, error) {
	if vals := r.ControlValues(oids.OidCMCStatusInfoV2); len(vals) > 0 {
		var s CMCStatusInfoV2
		if _, err := asn1.Unmarshal(vals[0], &s); err != nil {
			return nil, errInvalid("unmarshaling cmcStatusInfoV2", err)
		}
		return &s, nil
	}
	if vals := r.ControlValues(oids.OidCMCStatusInfo); len(vals) > 0 {
		var s CMCStatusInfo
		if _, err := asn1.Unmarshal(vals[0], &s); err != nil {
			return nil, errInvalid("unmarshaling cmcStatusInfo", err)
		}
		return &s, nil
	}
	return nil, nil
}

// BodyPartIDRef encodes a BodyPartReference that selects a single body part.
func BodyPartIDRef(id BodyPartID) asn1.RawValue {
	return asn1.RawValue{FullBytes: mustMarshal(int64(id))}
}

// BodyPartPathRef encodes a BodyPartReference that selects a nested body part
// by path.
func BodyPartPathRef(path ...BodyPartID) asn1.RawValue {
	ids := make([]BodyPartID, len(path))
	copy(ids, path)
	return asn1.RawValue{FullBytes: mustMarshal(ids)}
}

// MarshalControlList encodes a ControlList (the cmcControlProcessed value)
// from BodyPartReference encodings produced by BodyPartIDRef/BodyPartPathRef.
func MarshalControlList(refs ...asn1.RawValue) ([]byte, error) {
	return asn1.Marshal(ControlList{BodyList: refs})
}

// AddExtensions returns the parsed cmcAddExtensions controls (RFC 10002
// Section 6.5.2), which ask the responder to add extensions to the referenced
// certification requests.
func (r *Request) AddExtensions() ([]AddExtensions, error) {
	var out []AddExtensions
	for _, v := range r.ControlValues(oids.OidCMCAddExtensions) {
		var ae AddExtensions
		if _, err := asn1.Unmarshal(v, &ae); err != nil {
			return nil, errInvalid("unmarshaling cmcAddExtensions", err)
		}
		out = append(out, ae)
	}
	return out, nil
}

// ModCertTemplates returns the parsed cmcModCertTemplate controls (RFC 10002
// Section 6.5.1), which ask the responder to modify fields of the referenced
// certification requests.
func (r *Request) ModCertTemplates() ([]ModCertTemplate, error) {
	var out []ModCertTemplate
	for _, v := range r.ControlValues(oids.OidCMCModCertTemplate) {
		m, err := DecodeModCertTemplate(v)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// DecodeModCertTemplate parses a cmcModCertTemplate value positionally. The
// optional replace BOOLEAN cannot be a struct-optional RawValue: an optional
// RawValue field captures any next element, which would misattribute the
// certTemplate SEQUENCE to replace when the default is omitted.
func DecodeModCertTemplate(der []byte) (ModCertTemplate, error) {
	var m ModCertTemplate
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil || !seq.IsCompound || seq.Tag != asn1.TagSequence {
		return m, errInvalid("unmarshaling cmcModCertTemplate", err)
	}
	rest := seq.Bytes
	var path asn1.RawValue
	var err error
	if rest, err = asn1.Unmarshal(rest, &path); err != nil {
		return m, errInvalid("unmarshaling cmcModCertTemplate pkiDataReference", err)
	}
	if _, err := asn1.Unmarshal(path.FullBytes, &m.PkiDataReference); err != nil {
		return m, errInvalid("unmarshaling cmcModCertTemplate pkiDataReference", err)
	}
	var refs asn1.RawValue
	if rest, err = asn1.Unmarshal(rest, &refs); err != nil {
		return m, errInvalid("unmarshaling cmcModCertTemplate certReferences", err)
	}
	if _, err := asn1.Unmarshal(refs.FullBytes, &m.CertReferences); err != nil {
		return m, errInvalid("unmarshaling cmcModCertTemplate certReferences", err)
	}
	if len(rest) > 0 && rest[0] == asn1.TagBoolean { // universal BOOLEAN
		var field asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			return m, errInvalid("unmarshaling cmcModCertTemplate replace", err)
		}
		m.Replace = field
	}
	if len(rest) == 0 {
		return m, errInvalidf("cmcModCertTemplate has no certTemplate")
	}
	if rest, err = asn1.Unmarshal(rest, &m.CertTemplate); err != nil {
		return m, errInvalid("unmarshaling cmcModCertTemplate certTemplate", err)
	}
	if len(rest) > 0 {
		return m, errInvalidf("cmcModCertTemplate has trailing fields")
	}
	return m, nil
}

// ProcessedControls returns the BodyPartReferences carried in the request's
// cmcControlProcessed controls. These mark controls an upstream RA has
// already processed (RFC 10002 Section 6.19).
func (r *Request) ProcessedControls() ([]BodyPartReference, error) {
	var out []BodyPartReference
	for _, v := range r.ControlValues(oids.OidCMCControlProcessed) {
		var list ControlList
		if _, err := asn1.Unmarshal(v, &list); err != nil {
			return nil, errInvalid("unmarshaling cmcControlProcessed", err)
		}
		for _, ref := range list.BodyList {
			br, err := decodeBodyPartReference(ref)
			if err != nil {
				return nil, err
			}
			out = append(out, br)
		}
	}
	return out, nil
}

// ProcessedControlIDs returns the set of control bodyPartIDs marked as
// already processed by an upstream RA via cmcControlProcessed controls
// (RFC 10002 Section 6.19). A BodyPartPath reference marks its final
// element — the target of the path.
func (r *Request) ProcessedControlIDs() (map[BodyPartID]bool, error) {
	refs, err := r.ProcessedControls()
	if err != nil {
		return nil, err
	}
	processed := map[BodyPartID]bool{}
	for _, ref := range refs {
		if ref.BodyPartPath == nil {
			processed[ref.BodyPartID] = true
		} else if n := len(ref.BodyPartPath); n > 0 {
			processed[ref.BodyPartPath[n-1]] = true
		}
	}
	return processed, nil
}

// decodeBodyPartReference decodes the BodyPartReference CHOICE: an INTEGER
// selects a bodyPartID, a SEQUENCE selects a bodyPartPath.
func decodeBodyPartReference(raw asn1.RawValue) (BodyPartReference, error) {
	if raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence {
		var path BodyPartPath
		if _, err := asn1.Unmarshal(raw.FullBytes, &path); err != nil {
			return BodyPartReference{}, errInvalid("unmarshaling bodyPartPath", err)
		}
		return BodyPartReference{BodyPartID: -1, BodyPartPath: path}, nil
	}
	var id int64
	if _, err := asn1.Unmarshal(raw.FullBytes, &id); err != nil {
		return BodyPartReference{}, errInvalid("unmarshaling bodyPartID reference", err)
	}
	return BodyPartReference{BodyPartID: BodyPartID(id)}, nil
}

// UnhandledControls returns controlSequence attributes whose type is not in
// supported and whose bodyPartID is not marked processed by a
// cmcControlProcessed control. This is the set a compliant responder should
// reject with failInfo badRequest rather than silently ignore (RFC 10002
// Section 6.19).
//
// envelopeVerified reports whether the request's authenticity was established
// (a verified SignedData signature or an authenticated transport). The
// cmcControlProcessed mark asserts that a trusted upstream RA already
// processed the listed controls, so it is only honored when
// envelopeVerified is true — an unauthenticated requester cannot suppress the
// unsupported-control rejection for arbitrary controls.
func (r *Request) UnhandledControls(supported func(asn1.ObjectIdentifier) bool, envelopeVerified bool) ([]TaggedAttribute, error) {
	var processed map[BodyPartID]bool
	if envelopeVerified {
		var err error
		processed, err = r.ProcessedControlIDs()
		if err != nil {
			return nil, err
		}
	}
	var out []TaggedAttribute
	for _, a := range r.PKIData.ControlSequence {
		if a.AttrType.Equal(oids.OidCMCControlProcessed) {
			continue
		}
		if !supported(a.AttrType) && !processed[a.BodyPartID] {
			out = append(out, a)
		}
	}
	return out, nil
}

// NoncesEqual reports whether a CMC nonce (OCTET STRING) matches the expected
// bytes.
func NoncesEqual(encoded []byte, want []byte) bool {
	var got []byte
	if _, err := asn1.Unmarshal(encoded, &got); err != nil {
		return false
	}
	return bytes.Equal(got, want)
}
