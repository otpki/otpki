package certificateextension

import (
	"context"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"unicode/utf8"

	extPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ProtoToModel(proto *extPB.CustomCertificateExtension) (*sqlDB.CustomCertificateExtension, error) {
	return &sqlDB.CustomCertificateExtension{
		ID:            proto.GetIdUUID(),
		Oid:           proto.Oid,
		Name:          proto.Name,
		Description:   proto.Description,
		Critical:      proto.Critical,
		Required:      proto.Required,
		Dynamic:       proto.Dynamic,
		ValueEncoding: int32(proto.ValueEncoding),
		Value:         proto.Value,
	}, nil
}

func ModelToProto(ext *sqlDB.CustomCertificateExtension) (*extPB.CustomCertificateExtension, error) {
	return &extPB.CustomCertificateExtension{
		Id:            ext.ID.String(),
		Oid:           ext.Oid,
		Name:          ext.Name,
		Description:   ext.Description,
		Critical:      ext.Critical,
		Required:      ext.Required,
		Dynamic:       ext.Dynamic,
		ValueEncoding: extPB.CertificateExtensionValueEncoding(ext.ValueEncoding),
		Value:         ext.Value,
		CreatedAt:     timestamppb.New(ext.CreatedAt.Time),
		UpdatedAt:     timestamppb.New(ext.UpdatedAt.Time),
	}, nil
}

func ValidateExtensionValue(ctx context.Context, value []byte, encoding extPB.CertificateExtensionValueEncoding) error {
	switch encoding {
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_BIT_STRING:
		// Check value contains only 0s and 1s
		for _, b := range value {
			if b != '0' && b != '1' {
				return ErrCertificateExtensionInvalidData.New(ctx, "string must contain only '0' and '1' chars")
			}
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_INTEGER:
		if len(value) == 0 {
			return ErrCertificateExtensionInvalidData.New(ctx, "int value cannot be empty")
		}
		start := 0
		if value[0] == '-' {
			start = 1
		}
		for i := start; i < len(value); i++ {
			if value[i] < '0' || value[i] > '9' {
				return ErrCertificateExtensionInvalidData.New(ctx, "int value must contain only digits")
			}
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_BOOLEAN:
		str := string(value)
		if str != "true" && str != "false" {
			return ErrCertificateExtensionInvalidData.New(ctx, "bool value must be 'true' or 'false'")
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_NULL:
		if len(value) != 0 {
			return ErrCertificateExtensionInvalidData.New(ctx, "null value must be empty")
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_OCTET_STRING:
		// Check for non hex
		if len(value)%2 != 0 {
			return ErrCertificateExtensionInvalidData.New(ctx, "octet string must have even number of hex digits")
		}
		for _, b := range value { // de morgans
			if (b < '0' || b > '9') && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
				return ErrCertificateExtensionInvalidData.New(ctx, "octet string must contain only hex characters")
			}
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_PRINTABLE_STRING:
		// Check for non ascii
		for _, b := range value {
			if !isPrintableChar(b) {
				return ErrCertificateExtensionInvalidData.Errorf(ctx, "printable string contains invalid character: %c", b)
			}
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_IA5_STRING:
		// (ascii 0-127)
		for _, b := range value {
			if b > 127 {
				return ErrCertificateExtensionInvalidData.New(ctx, "IA5 string contains non-ASCII character")
			}
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_UTF8_STRING:
		// (UTF-8)
		if !utf8.Valid(value) {
			return ErrCertificateExtensionInvalidData.New(ctx, "invalid UTF-8 encoding")
		}
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_OBJECT:
		// For pre-encoded ASN.1, validate hex encoding
		if len(value)%2 != 0 {
			return ErrCertificateExtensionInvalidData.New(ctx, "DER object must have even number of hex digits")
		}
		for _, b := range value {
			if (b < '0' || b > '9') && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
				return ErrCertificateExtensionInvalidData.New(ctx, "DER object must contain only hexadecimal characters")
			}
		}
	default:
		return ErrCertificateExtensionInvalidData.Errorf(ctx, "unsupported encoding type: %v", encoding)
	}
	return nil
}

func isPrintableChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == ' ' || b == '\'' || b == '(' || b == ')' ||
		b == '+' || b == ',' || b == '-' || b == '.' ||
		b == '/' || b == ':' || b == '=' || b == '?'
}

// NOTE: Required because pkix.Extension.Value - expects DER-encoded bytes, not raw input
func EncodeExtensionValue(ctx context.Context, value []byte, encoding extPB.CertificateExtensionValueEncoding) ([]byte, error) {
	switch encoding {
	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_NULL:
		// ASN.1 NULL is encoded as tag 0x05, length 0x00
		return asn1.Marshal(asn1.NullRawValue)

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_BOOLEAN:
		boolVal := string(value) == "true"
		return asn1.Marshal(boolVal)

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_INTEGER:
		// Parse the string as a big.Int to handle arbitrarily large integers
		i := new(big.Int)
		if _, ok := i.SetString(string(value), 10); !ok {
			return nil, ErrCertificateExtensionInvalidData.Errorf(ctx, "invalid integer value: %s", string(value))
		}
		return asn1.Marshal(i)

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_BIT_STRING:
		// Convert string of '0' and '1' to a BitString
		bitLen := len(value)
		byteLen := (bitLen + 7) / 8
		bytes := make([]byte, byteLen)
		for i, b := range value {
			if b == '1' {
				bytes[i/8] |= 1 << (7 - (i % 8))
			}
		}
		bs := asn1.BitString{
			Bytes:     bytes,
			BitLength: bitLen,
		}
		return asn1.Marshal(bs)

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_OCTET_STRING:
		// Decode hex string to raw bytes, then encode as OCTET STRING
		decoded, err := hex.DecodeString(string(value))
		if err != nil {
			return nil, ErrCertificateExtensionInvalidData.Wrapf(ctx, err, "decoding octet string hex value")
		}
		return asn1.Marshal(decoded)

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_UTF8_STRING:
		// Marshal as UTF8String (ASN.1 tag 12)
		return asn1.MarshalWithParams(string(value), "utf8")

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_PRINTABLE_STRING:
		// Marshal as PrintableString (ASN.1 tag 19)
		return asn1.MarshalWithParams(string(value), "printable")

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_IA5_STRING:
		// Marshal as IA5String (ASN.1 tag 22)
		return asn1.MarshalWithParams(string(value), "ia5")

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_DER_OBJECT:
		// Value is already hex-encoded DER, just decode it
		decoded, err := hex.DecodeString(string(value))
		if err != nil {
			return nil, ErrCertificateExtensionInvalidData.Wrapf(ctx, err, "decoding DER object hex value")
		}
		return decoded, nil

	case extPB.CertificateExtensionValueEncoding_CERTIFICATE_EXTENSION_VALUE_ENCODING_UNSPECIFIED:
		return nil, ErrCertificateExtensionInvalidData.New(ctx, "value encoding must be specified")

	default:
		return nil, ErrCertificateExtensionInvalidData.Errorf(ctx, "unsupported encoding type: %v", encoding)
	}
}
