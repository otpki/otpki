package x509

import (
	"crypto"
	"slices"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	keyv1 "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	x509pb "github.com/otpki/otpki/gen/otpki/common/x509/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/localhelpers"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
)

func signatureAlgorithmFromProto(value x509pb.SignatureAlgorithm) (stdx509.SignatureAlgorithm, error) {
	return converters.ConvertProtoToSignatureAlgorithm(value)
}

func keyUsageFromProto(value x509pb.KeyUsage) stdx509.KeyUsage {
	switch value {
	case x509pb.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE:
		return stdx509.KeyUsageDigitalSignature
	case x509pb.KeyUsage_KEY_USAGE_CONTENT_COMMITMENT:
		return stdx509.KeyUsageContentCommitment
	case x509pb.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT:
		return stdx509.KeyUsageKeyEncipherment
	case x509pb.KeyUsage_KEY_USAGE_DATA_ENCIPHERMENT:
		return stdx509.KeyUsageDataEncipherment
	case x509pb.KeyUsage_KEY_USAGE_KEY_AGREEMENT:
		return stdx509.KeyUsageKeyAgreement
	case x509pb.KeyUsage_KEY_USAGE_CERT_SIGN:
		return stdx509.KeyUsageCertSign
	case x509pb.KeyUsage_KEY_USAGE_CRL_SIGN:
		return stdx509.KeyUsageCRLSign
	case x509pb.KeyUsage_KEY_USAGE_ENCIPHER_ONLY:
		return stdx509.KeyUsageEncipherOnly
	case x509pb.KeyUsage_KEY_USAGE_DECIPHER_ONLY:
		return stdx509.KeyUsageDecipherOnly
	default:
		return 0
	}
}

func keyUsagesFromProto(values []x509pb.KeyUsage) stdx509.KeyUsage {
	var result stdx509.KeyUsage
	for _, value := range values {
		result |= keyUsageFromProto(value)
	}
	return result
}

func extKeyUsageFromProto(value x509pb.ExtKeyUsage) (stdx509.ExtKeyUsage, error) {
	switch value {
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_SERVER_AUTH:
		return stdx509.ExtKeyUsageServerAuth, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_CLIENT_AUTH:
		return stdx509.ExtKeyUsageClientAuth, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_CODE_SIGNING:
		return stdx509.ExtKeyUsageCodeSigning, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_EMAIL_PROTECTION:
		return stdx509.ExtKeyUsageEmailProtection, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_IPSEC_END_SYSTEM:
		return stdx509.ExtKeyUsageIPSECEndSystem, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_IPSEC_TUNNEL:
		return stdx509.ExtKeyUsageIPSECTunnel, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_IPSEC_USER:
		return stdx509.ExtKeyUsageIPSECUser, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_TIME_STAMPING:
		return stdx509.ExtKeyUsageTimeStamping, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_OCSP_SIGNING:
		return stdx509.ExtKeyUsageOCSPSigning, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_ANY_UNSPECIFIED:
		return stdx509.ExtKeyUsageAny, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_MICROSOFT_SERVER_GATED_CRYPTO:
		return stdx509.ExtKeyUsageMicrosoftServerGatedCrypto, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_NETSCAPE_SERVER_GATED_CRYPTO:
		return stdx509.ExtKeyUsageNetscapeServerGatedCrypto, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_MICROSOFT_COMMERCIAL_CODE_SIGNING:
		return stdx509.ExtKeyUsageMicrosoftCommercialCodeSigning, nil
	case x509pb.ExtKeyUsage_EXT_KEY_USAGE_MICROSOFT_KERNEL_CODE_SIGNING:
		return stdx509.ExtKeyUsageMicrosoftKernelCodeSigning, nil
	default:
		return 0, x509Err.Base().Errorf("unsupported extended key usage %v", value)
	}
}

func extKeyUsagesFromProto(values []x509pb.ExtKeyUsage) ([]stdx509.ExtKeyUsage, error) {
	result := make([]stdx509.ExtKeyUsage, 0, len(values))
	for _, value := range values {
		usage, err := extKeyUsageFromProto(value)
		if err != nil {
			return nil, err
		}
		result = append(result, usage)
	}
	return result, nil
}

func keyTypeOf(key crypto.PublicKey) (keyv1.KeyType, error) {
	return localhelpers.DetermineKeyType(key)
}

func allowedKeyType(key crypto.PublicKey, allowed []keyv1.KeyType) bool {
	if len(allowed) == 0 {
		return true
	}
	keyType, err := keyTypeOf(key)
	if err != nil {
		return false
	}
	return slices.Contains(allowed, keyType)
}

func compatibleSignatureAlgorithm(signer crypto.Signer, algo stdx509.SignatureAlgorithm) bool {
	if algo == stdx509.UnknownSignatureAlgorithm {
		return true
	}
	keyType, err := keyTypeOf(signer.Public())
	if err != nil {
		return false
	}
	algos := localhelpers.GetCompatibleSigningAlgorithms(keyType)
	return slices.Contains(algos, algo)
}

func signatureAlgorithmToProto(value stdx509.SignatureAlgorithm) x509pb.SignatureAlgorithm {
	algo, err := converters.ConvertSignatureAlgorithmToProto(value)
	if err != nil {
		return x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
	}
	return algo
}

func keyUsagesFromStd(value stdx509.KeyUsage) []x509pb.KeyUsage {
	var values []x509pb.KeyUsage
	if value&stdx509.KeyUsageDigitalSignature != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_DIGITAL_SIGNATURE)
	}
	if value&stdx509.KeyUsageContentCommitment != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_CONTENT_COMMITMENT)
	}
	if value&stdx509.KeyUsageKeyEncipherment != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_KEY_ENCIPHERMENT)
	}
	if value&stdx509.KeyUsageDataEncipherment != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_DATA_ENCIPHERMENT)
	}
	if value&stdx509.KeyUsageKeyAgreement != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_KEY_AGREEMENT)
	}
	if value&stdx509.KeyUsageCertSign != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_CERT_SIGN)
	}
	if value&stdx509.KeyUsageCRLSign != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_CRL_SIGN)
	}
	if value&stdx509.KeyUsageEncipherOnly != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_ENCIPHER_ONLY)
	}
	if value&stdx509.KeyUsageDecipherOnly != 0 {
		values = append(values, x509pb.KeyUsage_KEY_USAGE_DECIPHER_ONLY)
	}
	return values
}

func extKeyUsagesFromStd(values []stdx509.ExtKeyUsage) []x509pb.ExtKeyUsage {
	var result []x509pb.ExtKeyUsage
	for _, v := range values {
		switch v {
		case stdx509.ExtKeyUsageAny:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_ANY_UNSPECIFIED)
		case stdx509.ExtKeyUsageServerAuth:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_SERVER_AUTH)
		case stdx509.ExtKeyUsageClientAuth:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_CLIENT_AUTH)
		case stdx509.ExtKeyUsageCodeSigning:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_CODE_SIGNING)
		case stdx509.ExtKeyUsageEmailProtection:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_EMAIL_PROTECTION)
		case stdx509.ExtKeyUsageIPSECEndSystem:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_IPSEC_END_SYSTEM)
		case stdx509.ExtKeyUsageIPSECTunnel:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_IPSEC_TUNNEL)
		case stdx509.ExtKeyUsageIPSECUser:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_IPSEC_USER)
		case stdx509.ExtKeyUsageTimeStamping:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_TIME_STAMPING)
		case stdx509.ExtKeyUsageOCSPSigning:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_OCSP_SIGNING)
		case stdx509.ExtKeyUsageNetscapeServerGatedCrypto:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_NETSCAPE_SERVER_GATED_CRYPTO)
		case stdx509.ExtKeyUsageMicrosoftServerGatedCrypto:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_MICROSOFT_SERVER_GATED_CRYPTO)
		case stdx509.ExtKeyUsageMicrosoftCommercialCodeSigning:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_MICROSOFT_COMMERCIAL_CODE_SIGNING)
		case stdx509.ExtKeyUsageMicrosoftKernelCodeSigning:
			result = append(result, x509pb.ExtKeyUsage_EXT_KEY_USAGE_MICROSOFT_KERNEL_CODE_SIGNING)
		}
	}
	return result
}

func profileSignatureAlgorithm(profile *x509v1.CertificateProfileConfig, issuer *x509v1.AuthorityConfig) x509pb.SignatureAlgorithm {
	algorithm := profile.GetSignatureAlgorithm()
	if algorithm == x509pb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED {
		return issuer.GetSignatureAlgorithm()
	}
	return algorithm
}

func resolveSignatureAlgorithm(value x509pb.SignatureAlgorithm, signer crypto.Signer) (stdx509.SignatureAlgorithm, error) {
	algo, err := signatureAlgorithmFromProto(value)
	if err != nil {
		return 0, err
	}
	if algo != stdx509.UnknownSignatureAlgorithm && !compatibleSignatureAlgorithm(signer, algo) {
		return 0, x509Err.Base().Errorf("signature algorithm %v is not compatible with the signer key", algo)
	}
	return algo, nil
}
