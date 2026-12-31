package trust

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/oids"
)

// Identity is what we keep after a certificate has passed the trust checks
// it tells us which certificate was verified and who issued it
// does not mean the certificate is allowed to enroll anything
type Identity struct {
	Leaf                *x509.Certificate
	Path                []*x509.Certificate
	IssuerSPKISHA256    [32]byte
	SubjectSerialNumber string
	AKID                []byte
	LeafFingerprint     [32]byte
	LoginID             string
}

// Key is a stable lookup key using the issuers public key and the subject serial
// vendor certificates do not have a subject serial here so they return an empty key
func (i *Identity) Key() string {
	// without a serial there is nothing we can use as the second part of the key
	if i == nil || i.SubjectSerialNumber == "" {
		return ""
	}
	// hex makes the issuer hash readable and base64 keeps the serial safe to use in a key
	return hex.EncodeToString(i.IssuerSPKISHA256[:]) + ":" + base64.RawURLEncoding.EncodeToString([]byte(i.SubjectSerialNumber))
}

// turn the verified certificate chain into the identity we pass back to callers
func verifiedIdentity(path []*x509.Certificate, policy Policy) (*Identity, error) {
	// we need both the leaf and its issuer to identify who signed this certificate
	if len(path) < 2 {
		return nil, fmt.Errorf("verified certificate path has no issuer")
	}
	// the first certificate is the client and the second is the issuer
	// copy the leaf key identifier so the returned identity owns its own bytes
	identity := &Identity{
		Leaf: path[0], Path: path,
		IssuerSPKISHA256: sha256.Sum256(path[1].RawSubjectPublicKeyInfo),
		LeafFingerprint:  sha256.Sum256(path[0].Raw),
		AKID:             slices.Clone(path[0].AuthorityKeyId),
	}
	// vendor authentication does not require a serial in the certificate subject
	if policy.Purpose == VendorCertificate || policy.Purpose == SignedMessage {
		return identity, nil
	}
	// use the configured subject field or the standard serialNumber field
	oid := policy.SerialOID
	if len(oid) == 0 {
		oid = oids.OidSerialNumber
	}
	// a client certificate must contain exactly one usable serial attribute
	var count int
	for _, attribute := range path[0].Subject.Names {
		// ignore subject fields other than the one configured for the serial
		if !attribute.Type.Equal(oid) {
			continue
		}
		// count matches even when the value might be invalid
		count++
		serial, ok := attribute.Value.(string)
		// reject missing or blank serial values instead of making an unusable identity
		if !ok || strings.TrimSpace(serial) == "" {
			return nil, fmt.Errorf("certificate subject serial %s must be a nonempty string", oid)
		}
		identity.SubjectSerialNumber = serial
	}
	// zero matches means no serial and multiple matches would make the identity ambiguous
	if count != 1 {
		return nil, fmt.Errorf("certificate subject requires exactly one serial attribute %s", oid)
	}
	return identity, nil
}
