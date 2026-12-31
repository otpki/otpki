package cmc

import (
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
)

// Microsoft places attributes in CSRs using non-standard ASN.1 encodings.
// These attributes carry important information like client identity and
// renewal requests.
//
// parseMicrosoftCSR mirrors crypto/x509's CSR parsing with extra tolerance
// for Microsoft's substandard attribute encodings.

type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type tbsCertificateRequest struct {
	Raw           asn1.RawContent
	Version       int
	Subject       asn1.RawValue
	PublicKey     publicKeyInfo
	RawAttributes []asn1.RawValue `asn1:"tag:0"`
}

type certificateRequest struct {
	Raw                asn1.RawContent
	TBSCSR             tbsCertificateRequest
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// parseMicrosoftCSR parses a DER-encoded PKCS #10 request produced by a
// Microsoft client, recovering non-standard attributes into
// CertificateRequest.Attributes.
func parseMicrosoftCSR(asn1Data []byte) (*x509.CertificateRequest, error) {
	baseCSR, err := x509.ParseCertificateRequest(asn1Data)
	if err != nil {
		return nil, err
	}

	// Unmarshal again so we can parse the raw data.
	var csr certificateRequest
	if _, err := asn1.Unmarshal(asn1Data, &csr); err != nil {
		return nil, err
	}

	baseCSR.Attributes = parseRawAttributes(csr.TBSCSR.RawAttributes) //nolint:staticcheck // Microsoft enrollment and renewal attributes are not X.509 extension requests.
	return baseCSR, nil
}

type attributeTypeAndValueSETGeneric struct {
	Type  asn1.ObjectIdentifier
	Value []asn1.RawValue `asn1:"set"`
}

func parseRawAttributes(rawAttributes []asn1.RawValue) []pkix.AttributeTypeAndValueSET {
	var attributes []pkix.AttributeTypeAndValueSET
	for _, rawAttr := range rawAttributes {
		var attr pkix.AttributeTypeAndValueSET
		_, err := asn1.Unmarshal(rawAttr.FullBytes, &attr)
		if err != nil {
			// attempt to parse as a "generic" attribute
			var genericAttr attributeTypeAndValueSETGeneric
			_, err = asn1.Unmarshal(rawAttr.FullBytes, &genericAttr)
			if err != nil {
				continue // skip if we cannot unmarshal
			}
			attrPtr, err := parseMSAttributes(genericAttr)
			if err != nil || attrPtr == nil {
				continue
			}
			attributes = append(attributes, *attrPtr)
		} else {
			// we unmarshalled a compliant structure
			attributes = append(attributes, attr)
		}
	}
	return attributes
}

type enrollmentCSP struct {
	Val      int
	Provider string // utf-16 string
}

func parseMSAttributes(genericAttr attributeTypeAndValueSETGeneric) (*pkix.AttributeTypeAndValueSET, error) {
	if len(genericAttr.Value) == 0 {
		return nil, nil
	}
	if genericAttr.Type.Equal(oids.OidOSVersion) {
		var osVersion string
		_, err := asn1.Unmarshal(genericAttr.Value[0].FullBytes, &osVersion)
		if err != nil {
			return nil, err
		}
		return &pkix.AttributeTypeAndValueSET{
			Type: genericAttr.Type,
			Value: [][]pkix.AttributeTypeAndValue{{{
				Type:  genericAttr.Type,
				Value: osVersion,
			}}},
		}, nil
	}
	if genericAttr.Type.Equal(oids.OidEnrollmentCspProvider) {
		var csp enrollmentCSP
		_, err := asn1.Unmarshal(genericAttr.Value[0].FullBytes, &csp)
		if err != nil {
			return nil, err
		}
		return &pkix.AttributeTypeAndValueSET{
			Type: genericAttr.Type,
			Value: [][]pkix.AttributeTypeAndValue{{{
				Type:  genericAttr.Type,
				Value: csp.Provider,
			}}},
		}, nil
	}
	if genericAttr.Type.Equal(oids.OidRequestClientInfo) {
		var clientInfo MSClientInfo
		_, err := asn1.Unmarshal(genericAttr.Value[0].FullBytes, &clientInfo)
		if err != nil {
			return nil, err
		}
		return &pkix.AttributeTypeAndValueSET{
			Type: genericAttr.Type,
			Value: [][]pkix.AttributeTypeAndValue{{{
				Type:  genericAttr.Type,
				Value: clientInfo,
			}}},
		}, nil
	}
	if genericAttr.Type.Equal(oids.OidRenewalCertificate) {
		cert, err := x509.ParseCertificate(genericAttr.Value[0].FullBytes)
		if err != nil {
			return nil, err
		}
		return &pkix.AttributeTypeAndValueSET{
			Type: genericAttr.Type,
			Value: [][]pkix.AttributeTypeAndValue{{{
				Type:  genericAttr.Type,
				Value: cert,
			}}},
		}, nil
	}
	return nil, nil
}
