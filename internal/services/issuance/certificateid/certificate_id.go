package certificateid

import (
	"crypto"
	_ "crypto/sha1" // #nosec G505 -- Register SHA-1 for legacy OCSP CertID issuer hashes; stronger hash variants are also indexed.
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/asn1"

	"github.com/google/uuid"
	iogoCrypto "github.com/otpki/iogo/crypto"
	"github.com/otpki/iogo/crypto/x509"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/pgx/utils"
)

var supportedHashes = []struct {
	name string
	hash iogoCrypto.Hasher
}{
	{name: "sha1", hash: crypto.SHA1},
	{name: "sha224", hash: crypto.SHA224},
	{name: "sha256", hash: crypto.SHA256},
	{name: "sha384", hash: crypto.SHA384},
	{name: "sha512", hash: crypto.SHA512},
}

func FromCertificateAndChain(certificateID uuid.UUID, certDER []byte, chainDER [][]byte) ([]sqlDB.MassInsertCertificateIDBatchParams, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	var issuer *x509.Certificate
	if len(chainDER) > 0 {
		issuer, err = x509.ParseCertificate(chainDER[0])
		if err != nil {
			return nil, err
		}
	} else {
		issuer = cert
	}

	return FromCertificates(certificateID, cert, issuer)
}

func FromCertificates(certificateID uuid.UUID, cert, issuer *x509.Certificate) ([]sqlDB.MassInsertCertificateIDBatchParams, error) {
	publicKey, err := issuerPublicKey(issuer)
	if err != nil {
		return nil, err
	}

	rows := make([]sqlDB.MassInsertCertificateIDBatchParams, 0, len(supportedHashes))
	for _, supportedHash := range supportedHashes {
		hash := supportedHash.hash.New()
		hash.Write(issuer.RawSubject)
		issuerNameHash := hash.Sum(nil)

		hash.Reset()
		hash.Write(publicKey)
		issuerKeyHash := hash.Sum(nil)

		hashEnum, err := converters.ConvertHashToProto(supportedHash.hash)
		if err != nil {
			return nil, err
		}

		rows = append(rows, sqlDB.MassInsertCertificateIDBatchParams{
			CertificateID:  certificateID,
			HashAlgorithm:  int32(hashEnum),
			IssuerNameHash: issuerNameHash,
			IssuerKeyHash:  issuerKeyHash,
			SerialNumber:   utils.BigIntToPGXNumeric(cert.SerialNumber),
		})
	}

	return rows, nil
}

func issuerPublicKey(issuer *x509.Certificate) ([]byte, error) {
	var publicKeyInfo struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &publicKeyInfo); err != nil {
		return nil, err
	}
	return publicKeyInfo.PublicKey.RightAlign(), nil
}

func init() {
	for _, supportedHash := range supportedHashes {
		if !supportedHash.hash.Available() {
			panic("unsupported hash: " + supportedHash.name)
		}
	}
}
