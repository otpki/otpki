// Package cmc implements the Certificate Management over CMS (CMC) protocol
// defined by RFC 10002 (which obsoletes RFCs 5272 and 6402). It provides the
// ASN.1 message types, Full/Simple PKI request parsing, PKI response
// construction, and control processing used by the X.509 certificate
// authority provider and by enrollment protocols that carry CMC (MSAE/WSTEP,
// EST /fullcmc).
package cmc

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"
)

// BodyPartID ::= INTEGER(0..4294967295)
type BodyPartID int64

// BodyPartIDMax is the largest legal BodyPartID value.
const BodyPartIDMax = 4294967295

// Valid reports whether id is inside the legal BodyPartID range
// (0..4294967295).
func (id BodyPartID) Valid() bool {
	return id >= 0 && id <= BodyPartIDMax
}

// BodyPartList ::= SEQUENCE SIZE (1..MAX) OF BodyPartID
type BodyPartList []BodyPartID

// BodyPartPath ::= SEQUENCE SIZE (1..MAX) OF BodyPartID
type BodyPartPath []BodyPartID

// BodyPartReference ::= CHOICE { bodyPartID BodyPartID, bodyPartPath BodyPartPath }
// Encoded as a raw value: an INTEGER selects bodyPartID, a SEQUENCE selects
// bodyPartPath.
type BodyPartReference struct {
	BodyPartID   BodyPartID
	BodyPartPath BodyPartPath
}

//	PKIData ::= SEQUENCE {
//	  controlSequence    SEQUENCE SIZE (0..MAX) OF TaggedAttribute,
//	  reqSequence        SEQUENCE SIZE (0..MAX) OF TaggedRequest,
//	  cmsSequence        SEQUENCE SIZE (0..MAX) OF TaggedContentInfo,
//	  otherMsgSequence   SEQUENCE SIZE (0..MAX) OF OtherMsg }
//
// reqSequence elements are kept as raw values because TaggedRequest is a
// CHOICE; use ParseTaggedRequest to decode them.
type PKIData struct {
	ControlSequence  []TaggedAttribute
	ReqSequence      []asn1.RawValue
	CmsSequence      []TaggedContentInfo
	OtherMsgSequence []OtherMsg
}

//	TaggedAttribute ::= SEQUENCE {
//	  bodyPartID         BodyPartID,
//	  attrType           OBJECT IDENTIFIER,
//	  attrValues         SET OF AttributeValue }
//
// AttrValues holds the complete SET OF encoding; use Values() or the typed
// decoders in controls.go to read individual values.
type TaggedAttribute struct {
	BodyPartID BodyPartID
	AttrType   asn1.ObjectIdentifier
	AttrValues asn1.RawValue `asn1:"set"`
}

//	TaggedRequest ::= CHOICE {
//	  tcr [0] TaggedCertificationRequest,
//	  crm [1] CertReqMsg,
//	  orm [2] SEQUENCE { bodyPartID, requestMessageType, requestMessageValue } }
//
// The CHOICE tags are IMPLICIT per the CMC ASN.1 module, so the raw value
// holds the content octets of the alternative directly.
type TaggedRequest struct {
	// Kind is the CHOICE tag: 0 = TaggedCertificationRequest (PKCS #10),
	// 1 = CertReqMsg (CRMF), 2 = other request message.
	Kind int
	// BodyPartID identifies this request within the PKIData.
	BodyPartID BodyPartID
	// Request is the DER encoding of the inner request: a PKCS #10
	// CertificationRequest for Kind 0, a CertReqMsg for Kind 1, or the raw
	// requestMessageValue for Kind 2.
	Request []byte
	// RequestType is set for Kind 2 (other request message OID).
	RequestType asn1.ObjectIdentifier
	// Raw is the complete DER encoding of the TaggedRequest (tag included),
	// as required by the encrypted POP witness computation.
	Raw []byte
}

//	TaggedCertificationRequest ::= SEQUENCE {
//	  bodyPartID            BodyPartID,
//	  certificationRequest  CertificationRequest }
type TaggedCertificationRequest struct {
	BodyPartID           BodyPartID
	CertificationRequest asn1.RawValue
}

// TaggedContentInfo ::= SEQUENCE { bodyPartID BodyPartID, contentInfo ContentInfo }
type TaggedContentInfo struct {
	BodyPartID  BodyPartID
	ContentInfo asn1.RawValue
}

//	OtherMsg ::= SEQUENCE {
//	  bodyPartID BodyPartID, otherMsgType OBJECT IDENTIFIER, otherMsgValue ANY }
type OtherMsg struct {
	BodyPartID    BodyPartID
	OtherMsgType  asn1.ObjectIdentifier
	OtherMsgValue asn1.RawValue
}

//	PKIResponse ::= SEQUENCE {
//	  controlSequence   SEQUENCE SIZE (0..MAX) OF TaggedAttribute,
//	  cmsSequence       SEQUENCE SIZE (0..MAX) OF TaggedContentInfo,
//	  otherMsgSequence  SEQUENCE SIZE (0..MAX) OF OtherMsg }
//
// ResponseBody ::= PKIResponse
type PKIResponse struct {
	ControlSequence  []TaggedAttribute
	CmsSequence      []TaggedContentInfo
	OtherMsgSequence []OtherMsg
}

// ResponseBody is the historical (RFC 2797) name of PKIResponse.
type ResponseBody = PKIResponse

// CMCStatus ::= INTEGER (RFC 10002 Section 6.1.3)
type CMCStatus int //nolint:revive // Keep the standard CMP/CMC ASN.1 type name used by protocol callers.

const (
	StatusSuccess         CMCStatus = 0
	StatusFailed          CMCStatus = 2
	StatusPending         CMCStatus = 3
	StatusNoSupport       CMCStatus = 4
	StatusConfirmRequired CMCStatus = 5
	StatusPOPRequired     CMCStatus = 6
	StatusPartial         CMCStatus = 7
)

func (s CMCStatus) String() string {
	switch s {
	case StatusSuccess:
		return "success"
	case StatusFailed:
		return "failed"
	case StatusPending:
		return "pending"
	case StatusNoSupport:
		return "noSupport"
	case StatusConfirmRequired:
		return "confirmRequired"
	case StatusPOPRequired:
		return "popRequired"
	case StatusPartial:
		return "partial"
	default:
		return "unknown"
	}
}

// CMCFailInfo ::= INTEGER (RFC 10002 Section 6.1.4)
type CMCFailInfo int //nolint:revive // Keep the standard CMP/CMC ASN.1 type name used by protocol callers.

const (
	FailBadAlg          CMCFailInfo = 0
	FailBadMessageCheck CMCFailInfo = 1
	FailBadRequest      CMCFailInfo = 2
	FailBadTime         CMCFailInfo = 3
	FailBadCertID       CMCFailInfo = 4
	FailUnsupportedExt  CMCFailInfo = 5
	FailMustArchiveKeys CMCFailInfo = 6
	FailBadIdentity     CMCFailInfo = 7
	FailPOPRequired     CMCFailInfo = 8
	FailPOPFailed       CMCFailInfo = 9
	FailNoKeyReuse      CMCFailInfo = 10
	FailInternalCAError CMCFailInfo = 11
	FailTryLater        CMCFailInfo = 12
	FailAuthDataFail    CMCFailInfo = 13
)

func (f CMCFailInfo) String() string {
	switch f {
	case FailBadAlg:
		return "badAlg"
	case FailBadMessageCheck:
		return "badMessageCheck"
	case FailBadRequest:
		return "badRequest"
	case FailBadTime:
		return "badTime"
	case FailBadCertID:
		return "badCertId"
	case FailUnsupportedExt:
		return "unsupportedExt"
	case FailMustArchiveKeys:
		return "mustArchiveKeys"
	case FailBadIdentity:
		return "badIdentity"
	case FailPOPRequired:
		return "popRequired"
	case FailPOPFailed:
		return "popFailed"
	case FailNoKeyReuse:
		return "noKeyReuse"
	case FailInternalCAError:
		return "internalCAError"
	case FailTryLater:
		return "tryLater"
	case FailAuthDataFail:
		return "authDataFail"
	default:
		return "unknown"
	}
}

// PendInfo ::= SEQUENCE { pendToken OCTET STRING, pendTime GeneralizedTime }
type PendInfo struct {
	PendToken []byte
	PendTime  time.Time `asn1:"generalized"`
}

//	CMCStatusInfo ::= SEQUENCE {
//	  cMCStatus CMCStatus, bodyList SEQUENCE SIZE (1..MAX) OF BodyPartID,
//	  statusString UTF8String OPTIONAL, otherInfo CHOICE { failInfo CMCFailInfo,
//	  pendInfo PendInfo } OPTIONAL }
//
// OtherInfo is a CHOICE encoded as a raw value (INTEGER = failInfo,
// SEQUENCE = pendInfo); use the typed constructors in controls.go.
type CMCStatusInfo struct { //nolint:revive // Keep the standard CMP/CMC ASN.1 type name used by protocol callers.
	CMCStatus    CMCStatus
	BodyList     BodyPartList
	StatusString string        `asn1:"optional,utf8"`
	OtherInfo    asn1.RawValue `asn1:"optional"`
}

//	CMCStatusInfoV2 ::= SEQUENCE {
//	  cMCStatus CMCStatus,
//	  bodyList SEQUENCE SIZE (1..MAX) OF BodyPartReference,
//	  statusString UTF8String OPTIONAL,
//	  otherInfo CHOICE { failInfo CMCFailInfo, pendInfo PendInfo,
//	    extendedFailInfo [1] SEQUENCE { failInfoOID OBJECT IDENTIFIER,
//	    failInfoValue ANY } } OPTIONAL }
type CMCStatusInfoV2 struct { //nolint:revive // Keep the standard CMP/CMC ASN.1 type name used by protocol callers.
	CMCStatus    CMCStatus
	BodyList     []asn1.RawValue // BodyPartReference CHOICE elements
	StatusString string          `asn1:"optional,utf8"`
	OtherInfo    asn1.RawValue   `asn1:"optional"`
}

// ExtendedFailInfo is the [1]-tagged otherInfo alternative of
// CMCStatusInfoV2.
type ExtendedFailInfo struct {
	FailInfoOID   asn1.ObjectIdentifier
	FailInfoValue asn1.RawValue
}

//	IdentityProofV2 ::= SEQUENCE {
//	  proofAlgID AlgorithmIdentifier, macAlgId AlgorithmIdentifier,
//	  witness OCTET STRING }
type IdentityProofV2 struct {
	ProofAlgID pkix.AlgorithmIdentifier
	MACAlgID   pkix.AlgorithmIdentifier
	Witness    []byte
}

//	AddExtensions ::= SEQUENCE {
//	  pkiDataReference BodyPartID, certReferences SEQUENCE OF BodyPartID,
//	  extensions SEQUENCE OF Extension }
type AddExtensions struct {
	PkiDataReference BodyPartID
	CertReferences   []BodyPartID
	Extensions       []pkix.Extension
}

//	ModCertTemplate ::= SEQUENCE {
//	  pkiDataReference BodyPartPath, certReferences BodyPartList,
//	  replace BOOLEAN DEFAULT TRUE, certTemplate CertTemplate }
//
// Replace carries the optional BOOLEAN as a raw value: DER requires a
// defaulted field to be omitted when it holds the default value, so an absent
// Replace means TRUE. Use ReplaceEnabled() to read the effective value.
type ModCertTemplate struct {
	PkiDataReference BodyPartPath
	CertReferences   BodyPartList
	Replace          asn1.RawValue `asn1:"optional"`
	CertTemplate     asn1.RawValue
}

// ReplaceEnabled reports the effective value of the DEFAULT TRUE replace
// field.
func (m ModCertTemplate) ReplaceEnabled() bool {
	if len(m.Replace.FullBytes) == 0 {
		return true
	}
	var b bool
	if _, err := asn1.Unmarshal(m.Replace.FullBytes, &b); err != nil {
		return true
	}
	return b
}

//	EncryptedPOP ::= SEQUENCE {
//	  request TaggedRequest, cms ContentInfo, thePOPAlgID AlgorithmIdentifier,
//	  witnessAlgID AlgorithmIdentifier, witness OCTET STRING }
type EncryptedPOP struct {
	Request      asn1.RawValue // complete TaggedRequest encoding
	CMS          asn1.RawValue // ContentInfo (EnvelopedData or AuthEnvelopedData)
	ThePOPAlgID  pkix.AlgorithmIdentifier
	WitnessAlgID pkix.AlgorithmIdentifier
	Witness      []byte
}

//	DecryptedPOP ::= SEQUENCE {
//	  bodyPartID BodyPartID, thePOPAlgID AlgorithmIdentifier, thePOP OCTET STRING }
type DecryptedPOP struct {
	BodyPartID  BodyPartID
	ThePOPAlgID pkix.AlgorithmIdentifier
	ThePOP      []byte
}

// LraPopWitness ::= SEQUENCE { pkiDataBodyid BodyPartID, bodyIds SEQUENCE OF BodyPartID }
type LraPopWitness struct {
	PkiDataBodyID BodyPartID
	BodyIDs       []BodyPartID
}

// GetCert ::= SEQUENCE { issuerName GeneralName, serialNumber INTEGER }
type GetCert struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}

//	GetCRL ::= SEQUENCE {
//	  issuerName Name, cRLName GeneralName OPTIONAL,
//	  time GeneralizedTime OPTIONAL, reasons ReasonFlags OPTIONAL }
type GetCRL struct {
	IssuerName asn1.RawValue
	CRLName    asn1.RawValue  `asn1:"optional"`
	Time       time.Time      `asn1:"optional,generalized"`
	Reasons    asn1.BitString `asn1:"optional"`
}

//	RevokeRequest ::= SEQUENCE {
//	  issuerName Name, serialNumber INTEGER, reason CRLReason,
//	  invalidityDate GeneralizedTime OPTIONAL, sharedSecret OCTET STRING OPTIONAL,
//	  comment UTF8String OPTIONAL }
type RevokeRequest struct {
	IssuerName     asn1.RawValue
	SerialNumber   *big.Int
	Reason         asn1.Enumerated
	InvalidityDate time.Time `asn1:"optional,generalized"`
	SharedSecret   []byte    `asn1:"optional"`
	Comment        string    `asn1:"optional,utf8"`
}

// IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber INTEGER }
// (CMCCertId ::= IssuerAndSerialNumber)
type IssuerAndSerialNumber struct {
	IssuerName   asn1.RawValue
	SerialNumber *big.Int
}

//	PublishTrustAnchors ::= SEQUENCE {
//	  seqNumber INTEGER, hashAlgorithm AlgorithmIdentifier,
//	  anchorHashes SEQUENCE OF OCTET STRING }
type PublishTrustAnchors struct {
	SeqNumber     *big.Int
	HashAlgorithm pkix.AlgorithmIdentifier
	AnchorHashes  [][]byte
}

//	CMCPublicationInfo ::= SEQUENCE {
//	  hashAlg AlgorithmIdentifier, certHashes SEQUENCE OF OCTET STRING,
//	  pubInfo PKIPublicationInfo }
type CMCPublicationInfo struct { //nolint:revive // Keep the standard CMP/CMC ASN.1 type name used by protocol callers.
	HashAlg    pkix.AlgorithmIdentifier
	CertHashes [][]byte
	PubInfo    PKIPublicationInfo
}

// PKIPublicationInfo ::= SEQUENCE { action INTEGER { dontPublish(0),
//
//	pleasePublish(1) }, pubInfos SEQUENCE SIZE (1..MAX) OF SinglePubInfo OPT }
type PKIPublicationInfo struct {
	Action   int
	PubInfos []SinglePubInfo `asn1:"optional"`
}

// SinglePubInfo ::= SEQUENCE { pubMethod INTEGER { dontCare(0), x500(1),
//
//	web(2), ldap(3) }, pubLocation GeneralName OPTIONAL }
type SinglePubInfo struct {
	PubMethod   int
	PubLocation asn1.RawValue `asn1:"optional"`
}

//	ControlList ::= SEQUENCE {
//	  bodyList SEQUENCE SIZE (1..MAX) OF BodyPartReference }
//
// ControlList is the value type of the cmcControlProcessed control
// (RFC 10002 Section 6.19), added by an RA to a request's controlSequence to
// tell downstream processors which controls it has already handled.
type ControlList struct {
	BodyList []asn1.RawValue
}

//	PopLinkWitnessV2 ::= SEQUENCE {
//	  keyGenAlgorithm AlgorithmIdentifier, macAlgorithm AlgorithmIdentifier,
//	  witness OCTET STRING }
type PopLinkWitnessV2 struct {
	KeyGenAlgorithm pkix.AlgorithmIdentifier
	MACAlgorithm    pkix.AlgorithmIdentifier
	Witness         []byte
}

// ChangeSubjectName ::= SEQUENCE { subject Name OPTIONAL,
//
//	subjectAlt [1] GeneralNames OPTIONAL }
type ChangeSubjectName struct {
	Subject    asn1.RawValue `asn1:"optional"`
	SubjectAlt asn1.RawValue `asn1:"optional,explicit,tag:1"`
}

//	CMCUnsignedData ::= SEQUENCE {
//	  bodyPartPath BodyPartPath, identifier OBJECT IDENTIFIER, content ANY }
type CMCUnsignedData struct { //nolint:revive // Keep the standard CMP/CMC ASN.1 type name used by protocol callers.
	BodyPartPath BodyPartPath
	Identifier   asn1.ObjectIdentifier
	Content      asn1.RawValue
}
