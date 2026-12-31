package publish

import (
	"context"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki-pkg/oopsie"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	taskv1 "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/samber/do/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// Handler returns a task handler that unpacks a PublishTask, derives the
// trigger event and CA provider from the concrete payload, and invokes the
// publisher synchronously in the worker.
func Handler(logger log.Logger, injector do.Injector) (func(context.Context, *asynq.Task) error, error) {
	pubExecutor, err := do.Invoke[publishers.Executor](injector)
	if err != nil {
		return nil, oopsie.In(tasks.ServiceName).Wrapf(context.Background(), err, "resolving publisher executor for publish task")
	}
	caStore, err := do.Invoke[certificateauthority.Store](injector)
	if err != nil {
		return nil, oopsie.In(tasks.ServiceName).Wrapf(context.Background(), err, "resolving certificate authority store for publish task")
	}

	return func(ctx context.Context, taskMsg *asynq.Task) error {
		msg := &taskv1.PublishTask{}
		if err := protojson.Unmarshal(taskMsg.Payload(), msg); err != nil {
			logger.Warn().Err(err).Msg("invalid publish task payload; skipping retry")
			return asynq.SkipRetry
		}

		publisherID := msg.GetPublisherIdUUID()
		if publisherID == uuid.Nil {
			logger.Warn().Msg("publish task missing publisher ID; skipping retry")
			return asynq.SkipRetry
		}

		event, payload, provider, err := unpackPayload(ctx, caStore, msg.GetPayload())
		if err != nil {
			switch oopsie.ConnectCodeOf(err) {
			case connect.CodeNotFound:
				logger.Warn().Err(err).Str("publisher", publisherID.String()).Msg("CA or payload target not found; skipping publish")
				return nil
			case connect.CodeInvalidArgument:
				logger.Warn().Err(err).Str("publisher", publisherID.String()).Msg("unresolvable publish task payload; skipping retry")
				return asynq.SkipRetry
			default:
				return err
			}
		}

		if err := pubExecutor.Publish(ctx, publisherID, event, payload, provider); err != nil {
			switch oopsie.ConnectCodeOf(err) {
			case connect.CodeNotFound, connect.CodeFailedPrecondition:
				logger.Warn().Err(err).Str("publisher", publisherID.String()).Msg("skipping publish")
				return nil
			case connect.CodeInvalidArgument:
				logger.Warn().Err(err).Str("publisher", publisherID.String()).Msg("permanent publish failure")
				return asynq.SkipRetry
			default:
				return err
			}
		}
		return nil
	}, nil
}

func unpackPayload(ctx context.Context, caStore certificateauthority.Store, payloadAny *anypb.Any) (publisherv1.PublisherTriggerEvent, proto.Message, string, error) {
	pm, err := payloadAny.UnmarshalNew()
	if err != nil {
		return 0, nil, "", err
	}

	switch p := pm.(type) {
	case *publisherv1.CertificatePublishedPayload:
		return publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_ISSUED, p, p.GetCertificate().GetProviderId(), nil
	case *publisherv1.CertificateRevokedPayload:
		return publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_CERTIFICATE_REVOKED, p, p.GetCertificate().GetProviderId(), nil
	case *publisherv1.EndEntityCredentialsIssuedPayload:
		return publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_END_ENTITY_CREDENTIALS_ISSUED, p, p.GetEndEntity().GetProviderId(), nil
	case *publisherv1.RevocationListPublishedPayload:
		crl := p.GetRevocationList()
		ca, err := caStore.GetCertificateAuthority(ctx, crl.GetCertificateAuthorityIdUUID())
		if err != nil {
			return 0, nil, "", err
		}
		return publisherv1.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_REVOCATION_LIST_PUBLISHED, p, ca.GetProviderId(), nil
	default:
		return 0, nil, "", tasks.ErrTaskInvalidData.New(ctx, "unknown publish payload type")
	}
}
