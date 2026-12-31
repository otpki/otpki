package cmc

import (
	"crypto"
	"encoding/asn1"
	"time"

	"github.com/otpki/otpki-pkg/oids"
)

// Microsoft CMC extensions used by WSTEP/MSAE enrollment (MS-WCCE).
//
// These structures reproduce the encoding Windows clients produce and
// consume, which differs in places from RFC 10002 (non-standard tagged
// attribute value types, nested SET wrappers, and the like).

// MSAddAttributesInfo is Microsoft's CMC_ADD_ATTRIBUTES_INFO structure,
// carried as an attribute value of a cmcAddAttributes control.
type MSAddAttributesInfo struct {
	DWORDDataRef       int
	CertificateRefNums []int
	Attrs              []MSCryptAttr `asn1:"set"`
}

// MSCryptAttr is Microsoft's CRYPT_ATTRIBUTE structure: an OID and a SET OF
// attribute values.
type MSCryptAttr struct {
	OID   asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

// MSClientInfo is Microsoft's client information structure carried in the
// requestClientInfo attribute.
type MSClientInfo struct {
	ClientID    int
	MachineName string
	UserName    string
	ProcessName string
}

// MSCertificateTemplateInfo is Microsoft's certificateTemplate extension
// value (OID + version numbers).
type MSCertificateTemplateInfo struct {
	OID          asn1.ObjectIdentifier
	MajorVersion int `asn1:"optional"`
	MinorVersion int `asn1:"optional"`
}

// MSAddAttributes returns every parsed cmcAddAttributes control value in the
// request. Each SET member of the control's attrValues is one
// CMCAddAttributesInfo.
func (r *Request) MSAddAttributes() ([]MSAddAttributesInfo, error) {
	var out []MSAddAttributesInfo
	for _, v := range r.ControlValues(oids.OidCMCAddAttributes) {
		var info MSAddAttributesInfo
		if _, err := asn1.Unmarshal(v, &info); err != nil {
			return nil, errInvalid("unmarshaling cmcAddAttributes value", err)
		}
		out = append(out, info)
	}
	return out, nil
}

// MSClientInfoValue extracts the Microsoft client information carried in a
// cmcAddAttributes control's requestClientInfo attribute, if present.
func (r *Request) MSClientInfo() (*MSClientInfo, error) {
	infos, err := r.MSAddAttributes()
	if err != nil {
		return nil, err
	}
	for _, info := range infos {
		for _, attr := range info.Attrs {
			if !attr.OID.Equal(oids.OidRequestClientInfo) {
				continue
			}
			values := attr.Value.Bytes
			if len(values) == 0 {
				continue
			}
			var clientInfo MSClientInfo
			if _, err := asn1.Unmarshal(values, &clientInfo); err != nil {
				return nil, errInvalid("unmarshaling requestClientInfo", err)
			}
			return &clientInfo, nil
		}
	}
	return nil, nil
}

// MSIssuedCertHash builds a single CMCAddAttributesInfo value carrying the
// issued certificate hash, in the form Microsoft clients expect:
//
//	CMCAddAttributesInfo {
//	  dwDataRef=0, rgReference={1}, rgAttribute={
//	    pszObjId=1.3.6.1.4.1.311.21.17, rgValue=SET { OCTET STRING hash } } }
//
// The returned DER is one attrValues member of a cmcAddAttributes control.
// The hash defaults to SHA-1 to match Windows clients; pass crypto.SHA256 or
// another crypto.Hash to select a stronger digest.
func MSIssuedCertHash(certDER []byte, hash crypto.Hash) ([]byte, error) {
	if hash == 0 {
		hash = crypto.SHA1
	}
	h := hash.New()
	h.Write(certDER)
	hashOctets, err := asn1.Marshal(h.Sum(nil))
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(MSAddAttributesInfo{
		DWORDDataRef:       0,
		CertificateRefNums: []int{1},
		Attrs: []MSCryptAttr{{
			OID:   oids.OidIssuedCertHash,
			Value: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: hashOctets},
		}},
	})
}

// AddMSIssuedCertHash adds a cmcAddAttributes control at the given attribute
// bodyPartID carrying the issued certificate hash, using Microsoft's
// encoding.
func (b *ResponseBuilder) AddMSIssuedCertHash(bodyPartID BodyPartID, certDER []byte, hash crypto.Hash) error {
	v, err := MSIssuedCertHash(certDER, hash)
	if err != nil {
		return err
	}
	b.AddAttribute(bodyPartID, oids.OidCMCAddAttributes, v)
	return nil
}

// MSPendInfo builds a PendInfo using Microsoft's encoding conventions: the
// pend token is an ASCII UUID inside an OCTET STRING and pendTime is a
// GeneralizedTime.
func MSPendInfo(requestID string, returnTime time.Time) PendInfo {
	return PendInfo{PendToken: []byte(requestID), PendTime: returnTime.UTC()}
}
