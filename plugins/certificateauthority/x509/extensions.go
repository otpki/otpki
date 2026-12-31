package x509

import (
	"crypto"
	"crypto/sha1" // #nosec G505 -- Legacy SKI/AKI identifiers remain supported; these are not certificate signatures.
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"net"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oids"
	extv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/localhelpers"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

type subjectPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

func generateKeyID(pub crypto.PublicKey, hashType x509pb.HashAlgorithm) ([]byte, error) {
	b, err := stdx509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "marshal public key")
	}
	var info subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(b, &info); err != nil {
		return nil, x509Err.Base().Wrapf(err, "unmarshal subject public key info")
	}

	switch hashType {
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHA1, x509pb.HashAlgorithm_HASH_ALGORITHM_UNSPECIFIED:
		// TODO: Confirm the legacy full-SPKI input versus the subjectPublicKey
		// BIT STRING used by other branches; plan identifier migration before changing it.
		sum := sha1.Sum(b) // #nosec G401 -- Preserve existing SHA-1 key identifiers while their input-format compatibility is reviewed.
		return sum[:], nil
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHA224:
		sum := sha256.Sum224(info.SubjectPublicKey.Bytes)
		return sum[:20], nil
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHA256:
		sum := sha256.Sum256(info.SubjectPublicKey.Bytes)
		return sum[:20], nil
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHA384:
		sum := sha512.Sum384(info.SubjectPublicKey.Bytes)
		return sum[:20], nil
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHA512:
		sum := sha512.Sum512(info.SubjectPublicKey.Bytes)
		return sum[:20], nil
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHAKE128:
		sum := sha3.SumSHAKE128(info.SubjectPublicKey.Bytes, 20)
		return sum, nil
	case x509pb.HashAlgorithm_HASH_ALGORITHM_SHAKE256:
		sum := sha3.SumSHAKE256(info.SubjectPublicKey.Bytes, 20)
		return sum, nil
	default:
		return nil, x509Err.Base().Errorf("unsupported key identifier hash algorithm %v", hashType)
	}
}

func encodeExtensionValue(value []byte, encoding extv1.CertificateExtensionValueEncoding) ([]byte, error) {
	switch encoding {
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_NULL:
		return asn1.Marshal(asn1.NullRawValue)
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_BOOLEAN:
		return asn1.Marshal(string(value) == "true")
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_INTEGER:
		i := new(big.Int)
		if _, ok := i.SetString(string(value), 10); !ok {
			return nil, x509Err.Base().Errorf("invalid integer value %q", string(value))
		}
		return asn1.Marshal(i)
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_BIT_STRING:
		bitLen := len(value)
		byteLen := (bitLen + 7) / 8
		bytes := make([]byte, byteLen)
		for i, b := range value {
			if b == '1' {
				bytes[i/8] |= 1 << (7 - (i % 8))
			}
		}
		bs := asn1.BitString{Bytes: bytes, BitLength: bitLen}
		return asn1.Marshal(bs)
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_OCTET_STRING:
		decoded, err := hex.DecodeString(string(value))
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "decode octet string hex")
		}
		return asn1.Marshal(decoded)
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_UTF8_STRING:
		return asn1.MarshalWithParams(string(value), "utf8")
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_PRINTABLE_STRING:
		if !isPrintableString(string(value)) {
			return nil, x509Err.Base().Errorf("value is not a valid PrintableString")
		}
		return asn1.MarshalWithParams(string(value), "printable")
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_IA5_STRING:
		for _, b := range value {
			if b > 127 {
				return nil, x509Err.Base().Errorf("IA5 string contains non-ASCII character")
			}
		}
		return asn1.MarshalWithParams(string(value), "ia5")
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_OBJECT:
		decoded, err := hex.DecodeString(string(value))
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "decode DER object hex")
		}
		return decoded, nil
	case extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_UNSPECIFIED:
		return nil, x509Err.Base().Errorf("extension value encoding must be specified")
	default:
		return nil, x509Err.Base().Errorf("unsupported extension value encoding %v", encoding)
	}
}

func isPrintableString(s string) bool {
	for _, b := range []byte(s) {
		if (b < 'A' || b > 'Z') &&
			(b < 'a' || b > 'z') &&
			(b < '0' || b > '9') &&
			b != ' ' && b != '\'' && b != '(' && b != ')' &&
			b != '+' && b != ',' && b != '-' && b != '.' &&
			b != '/' && b != ':' && b != '=' && b != '?' {
			return false
		}
	}
	return true
}

func buildCustomExtensions(resolved []*extv1.CustomCertificateExtension, csrExts, entityExts []pkix.Extension) ([]pkix.Extension, error) {
	var result []pkix.Extension
	for _, ext := range resolved {
		oid, err := converters.StringToOID(ext.Oid)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "invalid extension OID %q", ext.Oid)
		}

		var extValue []byte
		useDynamicValue := false
		if ext.Dynamic {
			csrExt := helpers.FindExtension(append(csrExts, entityExts...), oid)
			if len(csrExt.Id) == 0 {
				if ext.Required {
					return nil, x509Err.Base().Errorf("CSR missing required extension %s", ext.Oid)
				}
			} else {
				extValue = csrExt.Value
				useDynamicValue = true
			}
		}

		if !useDynamicValue {
			if ext.ValueEncoding == extv1.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_UNSPECIFIED {
				return nil, x509Err.Base().Errorf("unsupported value encoding %v for extension %s", ext.ValueEncoding, ext.Oid)
			}
			extValue, err = encodeExtensionValue(ext.Value, ext.ValueEncoding)
			if err != nil {
				return nil, x509Err.Base().Wrapf(err, "encode extension %s value", ext.Oid)
			}
		}

		result = append(result, pkix.Extension{Id: oid, Critical: ext.Critical, Value: extValue})
	}
	return result, nil
}

func buildKeyUsageExtension(usage stdx509.KeyUsage, critical bool) (pkix.Extension, error) {
	der, err := helpers.GetKeyUsageDER(usage)
	if err != nil {
		return pkix.Extension{}, x509Err.Base().Wrapf(err, "build key usage")
	}
	return pkix.Extension{Id: oids.OidKeyUsage, Value: der, Critical: critical}, nil
}

func buildExtendedKeyUsageExtension(ekus []stdx509.ExtKeyUsage, unknown []asn1.ObjectIdentifier, critical bool) (pkix.Extension, error) {
	der, err := helpers.GetExtKeyUsageDER(ekus, unknown)
	if err != nil {
		return pkix.Extension{}, x509Err.Base().Wrapf(err, "build extended key usage")
	}
	return pkix.Extension{Id: oids.OidExtKeyUsage, Value: der, Critical: critical}, nil
}

func buildSubjectAltNameExtension(attrs []*x509pb.SANAttribute, critical bool) (*pkix.Extension, error) {
	ext, err := localhelpers.SubjectAlternativeNameAttributesToPKIX(attrs, critical)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "build subject alternative name")
	}
	return ext, nil
}

func buildIssuerAltNameExtension(parent *stdx509.Certificate, sanValue []byte, critical bool) *pkix.Extension {
	var source pkix.Extension
	if parent != nil {
		source = helpers.FindExtension(parent.Extensions, oids.OidSubjectAltName)
	} else if len(sanValue) > 0 {
		source = pkix.Extension{Id: oids.OidSubjectAltName, Value: sanValue}
	}
	if len(source.Value) == 0 {
		return nil
	}
	source.Id = oids.OidIssuerAltName
	source.Critical = critical
	return &source
}

func buildNameConstraintExtension(permitted, excluded nameConstraints, critical bool) (*pkix.Extension, error) {
	ext, err := helpers.NameConstraintsToPKIX(
		permitted.dns, permitted.ip, permitted.email, permitted.uri,
		excluded.dns, excluded.ip, excluded.email, excluded.uri,
		critical,
	)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "build name constraints")
	}
	return ext, nil
}

func applyNameConstraints(template *stdx509.Certificate, permitted, excluded nameConstraints, critical bool) {
	hasAny := len(permitted.dns) > 0 || len(permitted.ip) > 0 || len(permitted.email) > 0 || len(permitted.uri) > 0 ||
		len(excluded.dns) > 0 || len(excluded.ip) > 0 || len(excluded.email) > 0 || len(excluded.uri) > 0
	if !hasAny {
		return
	}
	template.PermittedDNSDomainsCritical = critical
	template.PermittedDNSDomains = permitted.dns
	template.PermittedIPRanges = parseIPNets(permitted.ip)
	template.PermittedEmailAddresses = permitted.email
	template.PermittedURIDomains = permitted.uri
	template.ExcludedDNSDomains = excluded.dns
	template.ExcludedIPRanges = parseIPNets(excluded.ip)
	template.ExcludedEmailAddresses = excluded.email
	template.ExcludedURIDomains = excluded.uri
}

type nameConstraints struct {
	dns   []string
	ip    []string
	email []string
	uri   []string
}

func nameConstraintsFromAuthority(cfg *x509v1.AuthorityConfig) (permitted, excluded nameConstraints) {
	return nameConstraints{
		dns:   cfg.GetPermittedDnsDomains(),
		ip:    cfg.GetPermittedIpRanges(),
		email: cfg.GetPermittedEmailAddresses(),
		uri:   cfg.GetPermittedUriDomains(),
	}, nameConstraints{
		dns:   cfg.GetExcludedDnsDomains(),
		ip:    cfg.GetExcludedIpRanges(),
		email: cfg.GetExcludedEmailAddresses(),
		uri:   cfg.GetExcludedUriDomains(),
	}
}

func nameConstraintsFromEntity(cfg *x509v1.EndEntityConfig) (permitted, excluded nameConstraints) {
	return nameConstraints{
		dns:   cfg.GetPermittedDnsDomains(),
		ip:    cfg.GetPermittedIpRanges(),
		email: cfg.GetPermittedEmailAddresses(),
		uri:   cfg.GetPermittedUriDomains(),
	}, nameConstraints{
		dns:   cfg.GetExcludedDnsDomains(),
		ip:    cfg.GetExcludedIpRanges(),
		email: cfg.GetExcludedEmailAddresses(),
		uri:   cfg.GetExcludedUriDomains(),
	}
}

func parseIPNets(values []string) []*net.IPNet {
	var result []*net.IPNet
	for _, value := range values {
		_, ipnet, err := net.ParseCIDR(value)
		if err != nil {
			continue
		}
		result = append(result, ipnet)
	}
	return result
}

func buildFreshestCRLExtension(cdpURIs []string, critical bool) (*pkix.Extension, error) {
	if len(cdpURIs) == 0 {
		return nil, nil
	}
	var points []helpers.DistributionPoint
	for _, uri := range cdpURIs {
		points = append(points, helpers.DistributionPoint{
			DistributionPoint: helpers.DistributionPointName{
				FullName: []asn1.RawValue{{Tag: 6, Class: 2, Bytes: []byte(uri)}},
			},
		})
	}
	der, err := asn1.Marshal(points)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "marshal freshest CRL")
	}
	return &pkix.Extension{Id: oids.OidFreshestCrl, Value: der, Critical: critical}, nil
}

func buildIssuingDistributionPoint(uris []string) (pkix.Extension, error) {
	point := struct {
		DistributionPoint helpers.DistributionPointName `asn1:"tag:0"`
	}{}
	for _, uri := range uris {
		point.DistributionPoint.FullName = append(point.DistributionPoint.FullName, asn1.RawValue{Tag: 6, Class: 2, Bytes: []byte(uri)})
	}
	der, err := asn1.Marshal(point)
	if err != nil {
		return pkix.Extension{}, x509Err.Base().Wrapf(err, "marshal issuing distribution point")
	}
	return pkix.Extension{Id: oids.OidIssuingDistributionPoint, Critical: true, Value: der}, nil
}
