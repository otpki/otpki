package publishers

import (
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	plugins "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
	"google.golang.org/protobuf/proto"
)

func ValidatePayload(event publisherv1.PublisherTriggerEvent, payload proto.Message) error {
	switch event {
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_ISSUED,
		publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_REVOKED:
		_, err := plugins.CertificateFromPayload(event, payload)
		return err
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_REVOCATION_LIST_PUBLISHED:
		_, err := plugins.RevocationListFromPayload(event, payload)
		return err
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_END_ENTITY_CREDENTIALS_ISSUED:
		_, err := plugins.CredentialsFromPayload(event, payload)
		return err
	default:
		return plugins.ErrUnsupportedEvent("publisher", event)
	}
}
