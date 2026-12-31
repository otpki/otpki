package x509

import (
	"net"
	"net/url"
	"regexp"

	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

func validateSANAttributes(attrs []*x509pb.SANAttribute) error {
	for _, attr := range attrs {
		if attr == nil {
			continue
		}
		if attr.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_UNSPECIFIED {
			return x509Err.Base().Errorf("SAN attribute type must be specified")
		}
		if attr.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_IP_ADDRESS {
			if net.ParseIP(attr.AttributeValue) == nil {
				return x509Err.Base().Errorf("invalid IP address %q", attr.AttributeValue)
			}
		}
		if attr.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_URI {
			if _, err := url.ParseRequestURI(attr.AttributeValue); err != nil {
				return x509Err.Base().Wrapf(err, "invalid URI %q", attr.AttributeValue)
			}
		}
		if attr.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_OID {
			if _, err := converters.StringToOID(attr.Oid); err != nil {
				return x509Err.Base().Wrapf(err, "invalid SAN OID %q", attr.Oid)
			}
		}
	}
	return nil
}

func validateProfileSANAttribute(attr *x509v1.EndEntityProfileSANAttribute) error {
	if attr == nil {
		return nil
	}
	if attr.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_UNSPECIFIED {
		return x509Err.Base().Errorf("SAN attribute type must be specified")
	}
	if attr.AttributeType == x509pb.SANAttrType_SAN_ATTR_TYPE_OID {
		if attr.GetOid() == "" {
			return x509Err.Base().Errorf("OID attribute requires an OID")
		}
		if _, err := converters.StringToOID(attr.GetOid()); err != nil {
			return x509Err.Base().Wrapf(err, "invalid SAN OID %q", attr.GetOid())
		}
	} else if attr.GetOid() != "" {
		return x509Err.Base().Errorf("OID must be empty for non-OID attribute type %v", attr.GetAttributeType())
	}
	if attr.Validation && attr.GetRegex() == "" {
		return x509Err.Base().Errorf("validation requires a regex")
	}
	if attr.GetRegex() != "" {
		if _, err := regexp.Compile(attr.GetRegex()); err != nil {
			return x509Err.Base().Wrapf(err, "invalid regex %q", attr.GetRegex())
		}
	}
	if attr.GetRequired() && !attr.GetModifiable() && attr.GetAttributeValue() == "" {
		return x509Err.Base().Errorf("required non-modifiable attribute must have a default value")
	}
	return nil
}

func toSANAttributes(cfg any) []*x509pb.SANAttribute {
	switch c := cfg.(type) {
	case *x509v1.AuthorityConfig:
		return c.GetSubjectAlternativeNameAttributes()
	case *x509v1.EndEntityConfig:
		return c.GetSubjectAlternativeNameAttributes()
	}
	return nil
}
