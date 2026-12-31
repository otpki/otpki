package trust

import (
	"encoding/asn1"
	"fmt"
	"slices"

	"github.com/otpki/iogo/crypto/x509"
	"github.com/otpki/otpki-pkg/oids"
)

type Purpose uint8

const (
	// used for vendor certificates which must explicitly allow client authentication
	VendorCertificate Purpose = iota + 1
	// used for client certificates which also need a subject serial
	// checking proof of possession for the enrollment request happens elsewhere
	ClientCertificate
	// used to verify signed enrollment messages without TLS-specific EKU or subject serial requirements
	SignedMessage
)

// the caller chooses which cas to trust and what checks to apply
// revocation checking is on by default unless explicitly disabled
type Policy struct {
	TrustedCAIDs               []string
	Purpose                    Purpose
	CheckRevocation            *bool
	AllowUnavailableRevocation bool
	// which subject field holds the client serial
	// an empty value uses the standard serialNumber oid
	SerialOID asn1.ObjectIdentifier
}

// check whether this leaf certificate is suitable for the requested kind of login
func verifyPurpose(leaf *x509.Certificate, purpose Purpose) error {
	// a ca certificate should not be used as the client certificate
	if leaf.IsCA {
		return fmt.Errorf("certificate must be an end-entity certificate")
	}
	// vendor and client certificates have slightly different eku rules
	switch purpose {
	case VendorCertificate:
		// vendors must explicitly list clientAuth even if no eku extension exists
		if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			return fmt.Errorf("vendor client certificate requires clientAuth EKU")
		}
	case ClientCertificate:
		// client certificates can omit eku entirely
		// but if eku is present it has to allow any usage or clientAuth
		if hasExtension(leaf, oids.OidExtKeyUsage) &&
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) &&
			!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
			return fmt.Errorf("certificate extended key usage does not permit authentication")
		}
	case SignedMessage:
	default:
		return fmt.Errorf("unknown certificate purpose %d", purpose)
	}
	// if key usage is restricted we require the ability to make digital signatures
	// for client certificates an explicit key usage extension counts even when no bits are set
	keyUsageRestricted := leaf.KeyUsage != 0 || purpose != VendorCertificate && hasExtension(leaf, oids.OidKeyUsage)
	if keyUsageRestricted && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("certificate requires digitalSignature key usage")
	}
	return nil
}

func hasExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(oid) {
			return true
		}
	}
	return false
}
