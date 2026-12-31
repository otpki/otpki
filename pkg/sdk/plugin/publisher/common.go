package plugins

import (
	"time"

	"connectrpc.com/connect/v2"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	endentityv1 "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	revocationlistv1 "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	"github.com/samber/oops"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func SyntheticPayload(event publisherv1.PublisherTriggerEvent) (proto.Message, error) {
	now := time.Now().UTC()
	certificate := &certificatev1.Certificate{
		Id:             "00000000-0000-0000-0000-000000000001",
		ProviderId:     "synthetic",
		DisplayName:    "otpki-publisher-synthetic-test",
		SerialDisplay:  "1",
		SubjectDisplay: "CN=otpki-publisher-synthetic-test",
		IssuerDisplay:  "CN=otpki-publisher-synthetic-test",
		NotBefore:      timestamppb.New(now.Add(-time.Hour)),
		NotAfter:       timestamppb.New(now.Add(time.Hour)),
		CertificateChain: []*certificateauthorityv1.CertificateAuthorityArtifact{{
			Format: "synthetic-certificate",
			Data:   []byte("otpki synthetic certificate artifact"),
		}},
	}
	switch event {
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_ISSUED:
		return &publisherv1.CertificatePublishedPayload{Certificate: certificate}, nil
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_REVOKED:
		return &publisherv1.CertificateRevokedPayload{Certificate: certificate}, nil
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_REVOCATION_LIST_PUBLISHED:
		return &publisherv1.RevocationListPublishedPayload{RevocationList: &revocationlistv1.RevocationList{
			Id:                     "00000000-0000-0000-0000-000000000002",
			CertificateAuthorityId: "00000000-0000-0000-0000-000000000003",
			Number:                 "1",
			ThisUpdate:             timestamppb.New(now),
			NextUpdate:             timestamppb.New(now.Add(time.Hour)),
			Artifact: &certificateauthorityv1.CertificateAuthorityArtifact{
				Format: "synthetic-revocation-list",
				Data:   []byte("otpki synthetic revocation list artifact"),
			},
		}}, nil
	case publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_END_ENTITY_CREDENTIALS_ISSUED:
		return &publisherv1.EndEntityCredentialsIssuedPayload{
			EndEntity: &endentityv1.EndEntity{
				Id:          "00000000-0000-0000-0000-000000000004",
				LoginId:     "test-login-id",
				DisplayName: "OTPKI publisher test",
				Email:       "test@example.com",
			},
			Password: "test-password",
		}, nil
	default:
		return nil, oops.Code(connect.CodeInvalidArgument).In(pluginDomain).Errorf("unsupported publisher event %s", event)
	}
}
