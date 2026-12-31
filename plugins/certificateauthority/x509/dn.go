package x509

import (
	"regexp"

	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

func validateSubjectDNAttribute(attr *x509pb.SubjectDNAttribute) error {
	if attr == nil {
		return nil
	}
	if attr.AttributeType == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_UNSPECIFIED {
		return x509Err.Base().Errorf("subject DN attribute type must be specified")
	}
	if attr.AttributeType == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID {
		if _, err := converters.StringToOID(attr.GetOid()); err != nil {
			return x509Err.Base().Wrapf(err, "invalid OID %q", attr.GetOid())
		}
	}
	return nil
}

func validateProfileSubjectDNAttribute(attr *x509v1.EndEntityProfileSubjectDNAttribute) error {
	if attr == nil {
		return nil
	}
	if attr.AttributeType == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_UNSPECIFIED {
		return x509Err.Base().Errorf("subject DN attribute type must be specified")
	}
	if attr.AttributeType == x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID {
		if attr.GetOid() == "" {
			return x509Err.Base().Errorf("OID attribute requires an OID")
		}
		if _, err := converters.StringToOID(attr.GetOid()); err != nil {
			return x509Err.Base().Wrapf(err, "invalid OID %q", attr.GetOid())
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

func toSubjectDNAttributes(cfg any) []*x509pb.SubjectDNAttribute {
	switch c := cfg.(type) {
	case *x509v1.AuthorityConfig:
		return c.GetSubjectDnAttributes()
	case *x509v1.EndEntityConfig:
		return c.GetSubjectDnAttributes()
	}
	return nil
}
