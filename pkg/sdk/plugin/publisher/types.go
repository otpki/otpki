package plugins

import (
	"context"
	"crypto"
	"slices"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	revocationlistv1 "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	"github.com/samber/oops"
	"google.golang.org/protobuf/proto"
)

const pluginDomain = "issuance.publisher"

type Capabilities struct {
	SupportedEvents    []publisherv1.PublisherTriggerEvent
	SupportedProviders []string
}

// KeyProvider is a minimal key lookup interface that publisher plugins can use
// to resolve signing keys (for example, SCP publisher authentication) without
// importing the internal key service package.
type KeyProvider interface {
	GetKey(ctx context.Context, id uuid.UUID) (KeyData, error)
}

// KeyData is the information a publisher needs from a key.
type KeyData interface {
	GetSigner() (crypto.MessageSigner, bool)
}

type PublisherPlugin interface {
	PublisherType() string
	Capabilities() Capabilities
	Publish(context.Context, *publisherv1.Publisher, publisherv1.PublisherTriggerEvent, proto.Message) error
	TestConnection(context.Context, *publisherv1.Publisher) error
	ValidateConfig(context.Context, *publisherv1.Publisher) error
}

func CertificateFromPayload(event publisherv1.PublisherTriggerEvent, payload proto.Message) (*certificatev1.Certificate, error) {
	var certificate *certificatev1.Certificate
	switch event {
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_ISSUED:
		value, ok := payload.(*publisherv1.CertificatePublishedPayload)
		if !ok {
			return nil, invalidPayload(event, payload)
		}
		certificate = value.GetCertificate()
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_REVOKED:
		value, ok := payload.(*publisherv1.CertificateRevokedPayload)
		if !ok {
			return nil, invalidPayload(event, payload)
		}
		certificate = value.GetCertificate()
	default:
		return nil, ErrUnsupportedEvent("certificate", event)
	}
	if certificate == nil {
		return nil, oops.Code(connect.CodeInvalidArgument).In(pluginDomain).New("publisher payload has no certificate")
	}
	return certificate, nil
}

func RevocationListFromPayload(event publisherv1.PublisherTriggerEvent, payload proto.Message) (*revocationlistv1.RevocationList, error) {
	if event != publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_REVOCATION_LIST_PUBLISHED {
		return nil, ErrUnsupportedEvent("revocation list", event)
	}
	value, ok := payload.(*publisherv1.RevocationListPublishedPayload)
	if !ok {
		return nil, invalidPayload(event, payload)
	}
	if value.GetRevocationList() == nil {
		return nil, oops.Code(connect.CodeInvalidArgument).In(pluginDomain).New("publisher payload has no revocation list")
	}
	return value.GetRevocationList(), nil
}

func CredentialsFromPayload(event publisherv1.PublisherTriggerEvent, payload proto.Message) (*publisherv1.EndEntityCredentialsIssuedPayload, error) {
	if event != publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_END_ENTITY_CREDENTIALS_ISSUED {
		return nil, ErrUnsupportedEvent("end entity credentials", event)
	}
	value, ok := payload.(*publisherv1.EndEntityCredentialsIssuedPayload)
	if !ok {
		return nil, invalidPayload(event, payload)
	}
	if value.GetEndEntity() == nil {
		return nil, oops.Code(connect.CodeInvalidArgument).In(pluginDomain).New("publisher payload has no end entity")
	}
	return value, nil
}

func CertificateArtifact(certificate *certificatev1.Certificate) ([]byte, string, error) {
	for _, artifact := range certificate.GetCertificateChain() {
		if artifact != nil && len(artifact.GetData()) > 0 {
			return artifact.GetData(), artifact.GetFormat(), nil
		}
	}
	return nil, "", oops.Code(connect.CodeInvalidArgument).In(pluginDomain).New("certificate has no publishable certificate chain artifact")
}

func RevocationListArtifact(revocationList *revocationlistv1.RevocationList) ([]byte, string, error) {
	artifact := revocationList.GetArtifact()
	if artifact == nil || len(artifact.GetData()) == 0 {
		return nil, "", oops.Code(connect.CodeInvalidArgument).In(pluginDomain).New("revocation list has no publishable artifact")
	}
	return artifact.GetData(), artifact.GetFormat(), nil
}

func SupportsEvent(capabilities Capabilities, event publisherv1.PublisherTriggerEvent) bool {
	return slices.Contains(capabilities.SupportedEvents, event)
}

func ErrUnsupportedEvent(publisherType string, event publisherv1.PublisherTriggerEvent) error {
	return oops.Code(connect.CodeFailedPrecondition).In(pluginDomain).
		Public("publisher does not support this event").
		Errorf("%s publisher does not support event %s", publisherType, event)
}

func invalidPayload(event publisherv1.PublisherTriggerEvent, payload proto.Message) error {
	return oops.Code(connect.CodeInvalidArgument).In(pluginDomain).Errorf("invalid %s publisher payload type %T", event, payload)
}
