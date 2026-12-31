package localhelpers

import (
	"crypto/x509/pkix"

	"github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	eePb "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"golang.org/x/exp/constraints"
)

func GetEndEntityLoginID[T constraints.Integer](csr *x509.CertificateRequest, scheme eePb.LoginIDScheme, dnParts []T, fixed string, randomLen int64, prefix, postfix string) string {
	return GetEndEntityLoginIDBySubject(csr.Subject, scheme, dnParts, fixed, randomLen, prefix, postfix)
}

func GetEndEntityLoginIDBySubject[T constraints.Integer](subject pkix.Name, scheme eePb.LoginIDScheme, dnParts []T, fixed string, randomLen int64, prefix, postfix string) string {
	// set some sensible defaults and limits
	if scheme == eePb.LoginIDScheme_LOGIN_ID_SCHEME_UNSPECIFIED {
		scheme = eePb.LoginIDScheme_LOGIN_ID_SCHEME_DN_PART
	}
	if len(dnParts) == 0 {
		// try to use the CN if unspecified
		dnParts = []T{T(x509pb.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME)}
	}
	// arbitrary bounds
	if randomLen < 4 {
		randomLen = 4
	}
	if randomLen > 20 {
		randomLen = 20
	}
	name := ""
	switch scheme {
	case eePb.LoginIDScheme_LOGIN_ID_SCHEME_FULL:
		name = subject.String()
	case eePb.LoginIDScheme_LOGIN_ID_SCHEME_DN_PART:
		// find the first DN part that was provided in the subject
		shouldBreak := false
		for _, part := range dnParts {
			for _, component := range subject.Names {
				if attrType, recognized := OIDToSubjectDNAttrType(component.Type); recognized && part == T(attrType) {
					name = convertValueToString(component.Value)
					shouldBreak = true // immediately break both loops
					break
				}
			}
			if shouldBreak {
				break
			}
		}
	case eePb.LoginIDScheme_LOGIN_ID_SCHEME_DN_COMBO:
		var tmpDN pkix.Name
		for _, part := range dnParts {
			for _, component := range subject.Names {
				if attrType, recognized := OIDToSubjectDNAttrType(component.Type); recognized && part == T(attrType) {
					if convertValueToString(component.Value) != "" {
						tmpDN.ExtraNames = append(tmpDN.ExtraNames, component)
					}
				}
			}
		}
		name = tmpDN.String()
	case eePb.LoginIDScheme_LOGIN_ID_SCHEME_FIXED:
		name = fixed
	case eePb.LoginIDScheme_LOGIN_ID_SCHEME_RANDOM:
		rand, err := helpers.GenerateRandomURLSafeString(randomLen)
		if err != nil {
			return ""
		}
		name = rand
	}
	return prefix + name + postfix
}
