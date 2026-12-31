package certificateauthority

import (
	"context"
	"crypto"
	"time"

	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificate_authorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificate_profilev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	end_entityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	end_entity_profilev1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	revocation_listv1 "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

type Capabilities struct {
	// a list of plugin provided strings
	// representing encodings of supported certificate
	// artifact types
	CertificateFormats []string

	// list of plugin provided strings
	// representing encodings of supported certificate
	// request artifact types
	SigningRequestFormats []string

	// list of plugin provided strings
	// representing encodings of supported CA cert/key bundle
	// artifact types
	BundleFormats []string

	// list of plugin provided strings
	// representing encodings of CA revocation list
	// artifact types
	RevocationListFormats []string

	SelfSignedAuthorities bool
	ManagedAuthorities    bool
	ExternalAuthorities   bool
	Renewal               bool
	Rollover              bool
	LinkCertificates      bool
	AlternativeSignatures bool
	RevocationLists       bool
	DeltaRevocationLists  bool
	Bundles               bool
}

type SigningRequestPurpose uint8

const (
	SigningRequestPurposeInitial SigningRequestPurpose = iota
	SigningRequestPurposeRenewal
	SigningRequestPurposeRollover
)

type InspectCertificateRequest struct {
	CertificateChain []*certificate_authorityv1.CertificateAuthorityArtifact
}

type ImportCertificateAuthorityRequest struct {
	CertificateAuthority *certificate_authorityv1.CertificateAuthority
	CertificateChain     []*certificate_authorityv1.CertificateAuthorityArtifact
	PublicKey            crypto.PublicKey
	AlternativePublicKey crypto.PublicKey
	AuthorityMetadata    *certificatev1.CertificateAuthorityMetadata
}

type CreateSigningRequestRequest struct {
	CertificateAuthority      *certificate_authorityv1.CertificateAuthority
	CertificateProfile        *certificate_profilev1.CertificateProfile
	Signer                    crypto.Signer
	AlternativeSigner         crypto.Signer
	AuthenticatingSigner      crypto.Signer
	AuthenticatingCertificate *certificatev1.Certificate
	Purpose                   SigningRequestPurpose
}

type IssueCertificateRequest struct {
	CertificateAuthority        *certificate_authorityv1.CertificateAuthority
	SubjectCertificateAuthority *certificate_authorityv1.CertificateAuthority
	CertificateProfile          *certificate_profilev1.CertificateProfile
	EndEntityProfile            *end_entity_profilev1.EndEntityProfile
	EndEntity                   *end_entityv1.EndEntity
	SigningRequest              *certificate_authorityv1.CertificateAuthorityArtifact
	IssuerCertificate           *certificatev1.Certificate
	Signer                      crypto.Signer
	AlternativeSigner           crypto.Signer
	IssuanceMetadata            *certificatev1.CertificateIssuanceMetadata
	AuthorityMetadata           *certificatev1.CertificateAuthorityMetadata

	// NotBefore is a requested certificate start time. providers may ignore it
	// (for example when validity is decided by an external issuer).
	NotBefore *time.Time
}

type CreateLinkCertificateRequest struct {
	CertificateAuthority *certificate_authorityv1.CertificateAuthority
	CertificateProfile   *certificate_profilev1.CertificateProfile
	NewCertificate       *certificatev1.Certificate
	PreviousCertificate  *certificatev1.Certificate
	Signer               crypto.Signer
	AlternativeSigner    crypto.Signer
}

type CreateRevocationListRequest struct {
	CertificateAuthority *certificate_authorityv1.CertificateAuthority
	IssuerCertificate    *certificatev1.Certificate
	Certificates         []*certificatev1.Certificate
	CurrentLists         []*revocation_listv1.RevocationList
	Signer               crypto.Signer
	AlternativeSigner    crypto.Signer
	Delta                bool
}

type ImportCertificateAuthorityBundleRequest struct {
	CertificateAuthority *certificate_authorityv1.CertificateAuthority
	Format               string
	Data                 []byte
	Password             string
}

type ImportCertificateAuthorityBundleResult struct {
	KeyFormat              string
	KeyMaterial            []byte
	AlternativeKeyFormat   string
	AlternativeKeyMaterial []byte
	CertificateChain       []*certificate_authorityv1.CertificateAuthorityArtifact
	// ProviderConfig is provider configuration derived from the imported
	// bundle (e.g. the CA certificate's subject). When set, the service uses
	// it as the certificate authority's provider config.
	ProviderConfig *anypb.Any
}

type Provider interface {
	ID() ID
	Capabilities() Capabilities
	ValidateCertificateAuthority(context.Context, *certificate_authorityv1.CertificateAuthority) error
	ValidateCertificateProfile(context.Context, *certificate_profilev1.CertificateProfile) error
	ValidateEndEntityProfile(context.Context, *end_entity_profilev1.EndEntityProfile) error
	ValidateEndEntity(context.Context, *end_entityv1.EndEntity) error
	InspectCertificate(context.Context, *InspectCertificateRequest) (*certificatev1.Certificate, error)
	ImportCertificateAuthority(context.Context, *ImportCertificateAuthorityRequest) (*certificatev1.Certificate, error)
	CreateSigningRequest(context.Context, *CreateSigningRequestRequest) (*certificate_authorityv1.CertificateAuthorityArtifact, error)
	IssueCertificate(context.Context, *IssueCertificateRequest) (*certificatev1.Certificate, error)
	CreateLinkCertificate(context.Context, *CreateLinkCertificateRequest) (*certificatev1.Certificate, error)
	CreateRevocationLists(context.Context, *CreateRevocationListRequest) ([]*revocation_listv1.RevocationList, error)
}

type ServerKeygenRequest struct {
	SigningRequest *certificate_authorityv1.CertificateAuthorityArtifact
	EndEntity      *end_entityv1.EndEntity
	Protocol       certificatev1.IssuingProtocol
	Signer         crypto.Signer
}

// PublicKeyFingerprinter identifies the same primary public key in certificate
// and signing request artifacts using a Base64URL-encoded SHA-256 fingerprint.
type PublicKeyFingerprinter interface {
	PublicKeyFingerprint(context.Context, *certificate_authorityv1.CertificateAuthorityArtifact) (string, error)
}

// ServerKeygenRequestPreparer prepares an enrollment request using a generated key.
type ServerKeygenRequestPreparer interface {
	PrepareServerKeygenRequest(context.Context, *ServerKeygenRequest) (*certificate_authorityv1.CertificateAuthorityArtifact, error)
}

type BundleImporter interface {
	ImportCertificateAuthorityBundle(context.Context, *ImportCertificateAuthorityBundleRequest) (*ImportCertificateAuthorityBundleResult, error)
}

type ExternalAuthorityConfigImporter interface {
	ImportExternalCertificateAuthorityConfig(context.Context, *certificate_authorityv1.CertificateAuthority, []*certificate_authorityv1.CertificateAuthorityArtifact) (*anypb.Any, error)
}
