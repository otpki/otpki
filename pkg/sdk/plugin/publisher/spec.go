package plugins

import (
	"slices"

	"github.com/otpki/otpki-pkg/log"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	"google.golang.org/protobuf/proto"
)

type PublisherSpec struct {
	PublisherType      string
	NewConfig          func() proto.Message
	NewPublisher       func(log.Logger, KeyProvider) PublisherPlugin
	SupportedEvents    []publisherv1.PublisherTriggerEvent
	SupportedProviders []string
}

// SupportsProvider reports whether a publisher can handle a given CA provider.
// An empty SupportedProviders list means the publisher supports every provider.
func SupportsProvider(caps Capabilities, provider string) bool {
	if len(caps.SupportedProviders) == 0 {
		return true
	}
	return provider != "" && slices.Contains(caps.SupportedProviders, provider)
}

func PayloadType(event publisherv1.PublisherTriggerEvent) proto.Message {
	switch event {
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_ISSUED:
		return &publisherv1.CertificatePublishedPayload{}
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_REVOKED:
		return &publisherv1.CertificateRevokedPayload{}
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_REVOCATION_LIST_PUBLISHED:
		return &publisherv1.RevocationListPublishedPayload{}
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_END_ENTITY_CREDENTIALS_ISSUED:
		return &publisherv1.EndEntityCredentialsIssuedPayload{}
	default:
		return nil
	}
}
