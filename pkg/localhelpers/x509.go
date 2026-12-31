package localhelpers

import (
	"crypto"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oids"
	urisPkg "github.com/otpki/otpki-pkg/uris"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/samber/oops"
)

func GetEmailFromDNAndSAN(subjectDNAttrs []*x509pb.SubjectDNAttribute, sanAttrs []*x509pb.SANAttribute) string {
	var emailAddr string
	// prioritize SAN
	for _, san := range sanAttrs {
		if san.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_EMAIL_ADDRESS {
			emailAddr = san.AttributeValue
			break
		}
	}
	// fallback to DN attrs
	if emailAddr == "" {
		for _, attr := range subjectDNAttrs {
			if attr.AttributeType == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_EMAIL {
				emailAddr = attr.AttributeValue
				break
			}
		}
	}
	return emailAddr
}

func GetSubjectDNFromCertificateRequest(csr *x509.CertificateRequest) []*x509pb.SubjectDNAttribute {
	return GetSubjectDNFromPkixNames(csr.Subject.Names)
}

// SubjectDNAttributesToDNString converts SubjectDN attributes into a DN string.
//
// Output preserves input order and supports both known DN components and custom
// OID-backed components (SUBJECT_DN_ATTR_TYPE_UNSPECIFIED with Oid set).
func SubjectDNAttributesToDNString(attrs []*x509pb.SubjectDNAttribute) string {
	if len(attrs) == 0 {
		return ""
	}

	parts := make([]string, 0, len(attrs))
	for _, attr := range attrs {
		if attr == nil {
			continue
		}

		key := subjectDNAttrTypeToDNKey(attr)
		if key == "" {
			continue
		}

		parts = append(parts, fmt.Sprintf("%s=%s", key, escapeDNValue(attr.AttributeValue)))
	}

	return strings.Join(parts, ",")
}

func subjectDNAttrTypeToDNKey(attr *x509pb.SubjectDNAttribute) string {
	switch attr.AttributeType {
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME:
		return "CN"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COUNTRY:
		return "C"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION:
		return "O"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT:
		return "OU"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_LOCALITY:
		return "L"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_PROVINCE:
		return "ST"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_STREET_ADDRESS:
		return "STREET"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_POSTAL_CODE:
		return "POSTALCODE"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_SERIAL_NUMBER:
		return "serialNumber"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_EMAIL:
		return "emailAddress"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_DOMAIN_COMPONENT:
		return "DC"
	case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_UNSPECIFIED:
		if attr.Oid != "" {
			return attr.Oid
		}
		return ""
	default:
		return ""
	}
}

// escapeDNValue escapes DN attribute values using RFC4514-style escaping for
// delimiter and edge-case characters.
func escapeDNValue(v string) string {
	if v == "" {
		return ""
	}

	runes := []rune(v)
	last := len(runes) - 1

	var b strings.Builder
	b.Grow(len(v) + 4)

	for i, r := range runes {
		escape := false
		switch r {
		case ',', '+', '"', '\\', '<', '>', ';', '=':
			escape = true
		case '#':
			escape = i == 0
		case ' ':
			escape = i == 0 || i == last
		}

		if escape {
			b.WriteRune('\\')
		}
		b.WriteRune(r)
	}

	return b.String()
}

func GetSubjectDNFromPkixNames(names []pkix.AttributeTypeAndValue) []*x509pb.SubjectDNAttribute {
	var subjectDNAttrs []*x509pb.SubjectDNAttribute
	for _, nameAttr := range names {
		attrType, recognized := OIDToSubjectDNAttrType(nameAttr.Type)
		if recognized {
			attrValue := convertValueToString(nameAttr.Value)
			if attrValue != "" {
				subjectDNAttrs = append(subjectDNAttrs, &x509pb.SubjectDNAttribute{
					AttributeType:  attrType,
					AttributeValue: attrValue,
				})
			}
		} else {
			// handle unrecognized OIDs by storing the raw OID and value
			oidStr := nameAttr.Type.String()
			attrValue := convertValueToString(nameAttr.Value)
			if attrValue != "" {
				subjectDNAttrs = append(subjectDNAttrs, &x509pb.SubjectDNAttribute{
					AttributeType:  x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID,
					AttributeValue: attrValue,
					Oid:            oidStr,
				})
			}
		}
	}
	return subjectDNAttrs
}

func GetSANFromCertificateRequest(csr *x509.CertificateRequest) []*x509pb.SANAttribute {
	return GetSANFromExtensions(csr.Extensions)
}

func GetSANFromExtensions(exts []pkix.Extension) []*x509pb.SANAttribute {
	var sanAttrs []*x509pb.SANAttribute
	sanExt := helpers.FindExtension(exts, oids.OidSubjectAltName)
	if len(sanExt.Value) > 0 {
		sanAttrsPb, err := ParseSubjectAlternativeNameExtension(sanExt)
		if err != nil {
			return nil // cert req should've already been parsed by now
		}
		for _, san := range sanAttrsPb {
			sanAttrs = append(sanAttrs, &x509pb.SANAttribute{
				AttributeType:  san.AttributeType,
				AttributeValue: san.AttributeValue,
				Oid:            san.Oid,
			})
		}
	}
	return sanAttrs
}

func OIDToSubjectDNAttrType(oid asn1.ObjectIdentifier) (x509pb.SubjectDNAttrType, bool) {
	switch {
	case oid.Equal(oids.OidCommonName):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME, true
	case oid.Equal(oids.OidCountry):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COUNTRY, true
	case oid.Equal(oids.OidOrganization):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION, true
	case oid.Equal(oids.OidOrganizationalUnit):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT, true
	case oid.Equal(oids.OidLocality):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_LOCALITY, true
	case oid.Equal(oids.OidProvince):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_PROVINCE, true
	case oid.Equal(oids.OidStreetAddress):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_STREET_ADDRESS, true
	case oid.Equal(oids.OidPostalCode):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_POSTAL_CODE, true
	case oid.Equal(oids.OidSerialNumber):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_SERIAL_NUMBER, true
	case oid.Equal(oids.OidEmail):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_EMAIL, true
	case oid.Equal(oids.OidDomainComponent):
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_DOMAIN_COMPONENT, true
	default:
		return x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID, false
	}
}

func convertValueToString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func SubjectDNAttributesToPKIX(attrs []*x509pb.SubjectDNAttribute, cnPrefix, cnSuffix *string) pkix.Name {
	dn := pkix.Name{}
	// we have to append to extra names and not use the pkix.Name fields so that we can have more than 1 field (ex. 2 common names)
	for _, dnComponent := range attrs {
		attr := pkix.AttributeTypeAndValue{}
		switch dnComponent.AttributeType {
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME:
			attr.Type = oids.OidCommonName
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COUNTRY:
			attr.Type = oids.OidCountry
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION:
			attr.Type = oids.OidOrganization
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT:
			attr.Type = oids.OidOrganizationalUnit
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_LOCALITY:
			attr.Type = oids.OidLocality
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_PROVINCE:
			attr.Type = oids.OidProvince
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_STREET_ADDRESS:
			attr.Type = oids.OidStreetAddress
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_POSTAL_CODE:
			attr.Type = oids.OidPostalCode
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_SERIAL_NUMBER:
			attr.Type = oids.OidSerialNumber
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_EMAIL:
			attr.Type = oids.OidEmail
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_DOMAIN_COMPONENT:
			attr.Type = oids.OidDomainComponent
		case x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID:
			// handle arbitrary OIDs
			if dnComponent.Oid != "" {
				oid, err := converters.StringToOID(dnComponent.Oid)
				if err == nil {
					attr.Type = oid
				} else {
					continue // skip invalid OID
				}
			} else {
				continue // skip if no OID provided
			}
		default:
			continue
		}
		if attr.Type.Equal(oids.OidCommonName) {
			if cnPrefix != nil {
				dnComponent.AttributeValue = *cnPrefix + dnComponent.AttributeValue
			}
			if cnSuffix != nil {
				dnComponent.AttributeValue += *cnSuffix
			}
		}
		attr.Value = dnComponent.AttributeValue
		dn.ExtraNames = append(dn.ExtraNames, attr)
	}
	return dn
}

func SubjectAlternativeNameAttributesToPKIX(attrs []*x509pb.SANAttribute, extCritical bool) (*pkix.Extension, error) {
	// set SAN from EE
	var dnsNames []string
	var emailAddresses []string
	var ipAddresses []net.IP
	var uris []*url.URL
	var otherNames []*helpers.OtherName

	for _, sanComponent := range attrs {
		switch sanComponent.AttributeType {
		case x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME:
			dnsNames = append(dnsNames, sanComponent.AttributeValue)
		case x509pb.SANAttrType_SAN_ATTR_TYPE_EMAIL_ADDRESS:
			emailAddresses = append(emailAddresses, sanComponent.AttributeValue)
		case x509pb.SANAttrType_SAN_ATTR_TYPE_IP_ADDRESS:
			ip := net.ParseIP(sanComponent.AttributeValue)
			if ip != nil {
				ipAddresses = append(ipAddresses, ip)
			}
		case x509pb.SANAttrType_SAN_ATTR_TYPE_URI:
			uriStr := sanComponent.AttributeValue
			if normalized, nerr := urisPkg.Normalize(uriStr); nerr == nil {
				uriStr = normalized
			}
			parsedURI, err := url.Parse(uriStr)
			if err == nil {
				uris = append(uris, parsedURI)
			}
		case x509pb.SANAttrType_SAN_ATTR_TYPE_MS_UPN:
			otherNames = append(otherNames, &helpers.OtherName{
				TypeID: oids.OidMSUserPrincipalName, // OID for MS UPN
				Value:  sanComponent.AttributeValue,
			})
		case x509pb.SANAttrType_SAN_ATTR_TYPE_KRB5_KPN:
			kpnStr := strings.Split(sanComponent.AttributeValue, "@")
			if len(kpnStr) != 2 {
				return nil, oops.In(helpers.ServiceName).Errorf("invalid kpn (must be <principal>@<realm>): %s", sanComponent.AttributeValue)
			}
			kpn := helpers.KRB5PrincipalName{
				Realm:         kpnStr[1],
				PrincipalName: kpnStr[0],
			}
			otherNames = append(otherNames, &helpers.OtherName{
				TypeID:     oids.OidKerberosPrincipalName, // OID for KRB5 KPN
				Structured: kpn,
			})
		case x509pb.SANAttrType_SAN_ATTR_TYPE_HW_MODULE:
			hwSplit := strings.Split(sanComponent.AttributeValue, ";")
			if len(hwSplit) != 2 {
				return nil, oops.In(helpers.ServiceName).Errorf("invalid hwModuleName (must be <oid>;<hexstring>): %s", sanComponent.AttributeValue)
			}
			hwTypeOid, err := converters.StringToOID(hwSplit[0])
			if err != nil {
				return nil, oops.In(helpers.ServiceName).Wrapf(err, "hwModuleName Type OID failed to parse: %s", hwSplit[0])
			}
			hexSerialBytes, err := hex.DecodeString(hwSplit[1])
			if err != nil {
				return nil, oops.In(helpers.ServiceName).Wrapf(err, "hwModuleName SerialNumber failed to parse: %s", hwSplit[1])
			}
			hwModuleName := helpers.HwModuleName{
				HwType:      hwTypeOid,
				HwSerialNum: hexSerialBytes,
			}
			otherNames = append(otherNames, &helpers.OtherName{
				TypeID:     oids.OidHardwareModuleName,
				Structured: hwModuleName,
			})
		case x509pb.SANAttrType_SAN_ATTR_TYPE_OID:
			// handle arbitrary otherName OIDs
			if sanComponent.Oid != "" {
				oid, err := converters.StringToOID(sanComponent.Oid)
				if err == nil {
					otherNames = append(otherNames, &helpers.OtherName{
						TypeID: oid,
						Value:  sanComponent.AttributeValue,
					})
				}
			}
		}
	}

	if len(dnsNames) > 0 || len(emailAddresses) > 0 || len(ipAddresses) > 0 ||
		len(uris) > 0 || len(otherNames) > 0 {
		sanValue, err := helpers.BuildSubjectAltNameExtension(dnsNames, emailAddresses, ipAddresses, uris, otherNames)
		if err != nil {
			return nil, oops.In(helpers.ServiceName).Wrapf(err, "building SAN extension")
		}
		return &pkix.Extension{
			Id:       oids.OidSubjectAltName, // OID for SubjectAltName
			Value:    sanValue,
			Critical: extCritical,
		}, nil
	}
	return nil, nil
}

func ParseSubjectAlternativeNameExtension(ext pkix.Extension) ([]*x509pb.SANAttribute, error) {
	if len(ext.Value) == 0 {
		return nil, nil
	}

	var sanAttrs []*x509pb.SANAttribute
	var sequence asn1.RawValue
	_, err := asn1.Unmarshal(ext.Value, &sequence)
	if err != nil {
		return nil, oops.In(helpers.ServiceName).Wrapf(err, "unmarshalling SAN extension")
	}

	if sequence.Class != asn1.ClassUniversal || sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
		return nil, oops.In(helpers.ServiceName).New("SAN extension is not a valid SEQUENCE")
	}

	rest := sequence.Bytes
	for len(rest) > 0 {
		var v asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &v)
		if err != nil {
			return nil, oops.In(helpers.ServiceName).Wrapf(err, "unmarshalling SAN value")
		}

		var attrType x509pb.SANAttrType
		var attrValue string

		if v.Class == asn1.ClassContextSpecific {
			switch v.Tag {
			case 1: // rfc822Name (email)
				attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_EMAIL_ADDRESS
				attrValue = string(v.Bytes)
			case 2: // dNSName
				attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_DNS_NAME
				attrValue = string(v.Bytes)
			case 6: // uniformResourceIdentifier
				attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_URI
				attrValue = string(v.Bytes)
			case 7: // iPAddress
				attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_IP_ADDRESS
				ip := net.IP(v.Bytes)
				attrValue = ip.String()
			case 0: // otherName (custom SANs like MS UPN, KRB5 KPN)
				var otherName struct {
					TypeID asn1.ObjectIdentifier
					Value  asn1.RawValue `asn1:"explicit,tag:0"`
				}
				_, err := asn1.UnmarshalWithParams(v.FullBytes, &otherName, "tag:0")
				if err != nil {
					continue
				}

				switch {
				case otherName.TypeID.Equal(oids.OidMSUserPrincipalName):
					attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_MS_UPN
					var upnValue string
					_, err = asn1.Unmarshal(otherName.Value.FullBytes, &upnValue)
					if err == nil {
						attrValue = upnValue
					}
				case otherName.TypeID.Equal(oids.OidKerberosPrincipalName):
					var kpn helpers.KRB5PrincipalName
					_, err = asn1.Unmarshal(otherName.Value.FullBytes, &kpn)
					if err == nil {
						attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_KRB5_KPN
						attrValue = fmt.Sprintf("%s@%s", kpn.PrincipalName, kpn.Realm)
					}
				case otherName.TypeID.Equal(oids.OidHardwareModuleName):
					var hwMod helpers.HwModuleName
					_, err = asn1.Unmarshal(otherName.Value.Bytes, &hwMod)
					if err == nil {
						attrType = x509pb.SANAttrType_SAN_ATTR_TYPE_HW_MODULE
						attrValue = fmt.Sprintf("%s;%s", hwMod.HwType, hex.EncodeToString(hwMod.HwSerialNum))
					}
				default:
					// handle unrecognized otherName OIDs by storing the raw OID and value
					oidStr := otherName.TypeID.String()
					var rawValue string
					_, err = asn1.Unmarshal(otherName.Value.FullBytes, &rawValue)
					if err == nil && rawValue != "" {
						sanAttrs = append(sanAttrs, &x509pb.SANAttribute{
							AttributeType:  x509pb.SANAttrType_SAN_ATTR_TYPE_OID,
							AttributeValue: rawValue,
							Oid:            oidStr,
						})
					}
				}
			default:
				continue
			}

			if attrValue != "" {
				sanAttrs = append(sanAttrs, &x509pb.SANAttribute{
					AttributeType:  attrType,
					AttributeValue: attrValue,
				})
			}
		}
	}

	return sanAttrs, nil
}

// CertificateTemplateToCSR converts a certificate template to an x509 CSR
func CertificateTemplateToCSR(template *x509pb.CertificateTemplate, signer crypto.Signer) ([]byte, error) {
	// Convert public key from proto if needed
	var publicKey crypto.PublicKey
	if len(template.PublicKey) > 0 {
		pubKey, err := converters.ConvertProtoToPublicKey(template.PublicKey)
		if err != nil {
			return nil, oops.In(helpers.ServiceName).Wrapf(err, "converting public key from proto")
		}
		publicKey = pubKey
	} else {
		publicKey = signer.Public()
	}

	// create the CSR template
	csrTemplate := x509.CertificateRequest{
		Subject:            SubjectDNAttributesToPKIX(template.SubjectDnAttributes, nil, nil), // NOTE do not use original_subject_dn
		PublicKey:          publicKey,
		SignatureAlgorithm: x509.UnknownSignatureAlgorithm, // will be set by signer
	}

	// add subject alternative names from template
	if len(template.SubjectAlternativeNameAttributes) > 0 {
		sanExt, err := SubjectAlternativeNameAttributesToPKIX(template.SubjectAlternativeNameAttributes, false)
		if err != nil {
			return nil, oops.In(helpers.ServiceName).Wrapf(err, "converting SAN attributes")
		}
		if sanExt != nil {
			csrTemplate.ExtraExtensions = append(csrTemplate.ExtraExtensions, *sanExt)
		}
	}

	// add custom extensions from template
	for _, ext := range template.Extensions {
		oid, err := converters.ConvertProtoToObjectIdentifier(ext.Id)
		if err != nil {
			return nil, oops.In(helpers.ServiceName).Wrapf(err, "converting extension OID")
		}
		csrTemplate.ExtraExtensions = append(csrTemplate.ExtraExtensions, pkix.Extension{
			Id:       oid,
			Critical: ext.Critical,
			Value:    ext.Value,
		})
	}

	// add name constraints from template
	ncExt, err := helpers.NameConstraintsToPKIX(
		template.PermittedDnsDomains,
		template.PermittedIpRanges,
		template.PermittedEmailAddresses,
		template.PermittedUriDomains,
		template.ExcludedDnsDomains,
		template.ExcludedIpRanges,
		template.ExcludedEmailAddresses,
		template.ExcludedUriDomains,
		true,
	)
	if err != nil {
		return nil, oops.In(helpers.ServiceName).Wrapf(err, "converting name constraints")
	}
	if ncExt != nil {
		csrTemplate.ExtraExtensions = append(csrTemplate.ExtraExtensions, *ncExt)
	}

	// create the CSR
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &csrTemplate, signer)
	if err != nil {
		return nil, oops.In(helpers.ServiceName).Wrapf(err, "creating CSR")
	}

	return csrDER, nil
}
