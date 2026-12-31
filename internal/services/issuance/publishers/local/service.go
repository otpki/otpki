package local

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/oopsie"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	taskv1 "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/database"
	dbsql "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/pkg/asynqwrap"
	plugins "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
	"github.com/samber/oops"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

type PluginService struct {
	plugins      map[string]plugins.PublisherPlugin
	db           database.Querier
	envCryptoSvc envcrypto.Service
	taskClient   asynqwrap.Client
	taskQueue    string
	outbox       *Outbox
}

func NewService(db database.Querier, pluginMap map[string]plugins.PublisherPlugin, envCryptoSvc envcrypto.Service, taskClient asynqwrap.Client, taskQueue string) *PluginService {
	return &PluginService{db: db, plugins: pluginMap, envCryptoSvc: envCryptoSvc, taskClient: taskClient, taskQueue: taskQueue}
}

func (p *PluginService) loadPublisher(ctx context.Context, id uuid.UUID) (*publisherv1.Publisher, error) {
	row, err := p.db.SelectPublisher(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, publishers.ErrPublisherNotFound.Wrapf(ctx, err, "selecting publisher %s", id)
		}
		return nil, oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "selecting publisher %s", id)
	}
	if err := envcrypto.DecryptFields(ctx, &row, p.envCryptoSvc, publishers.EncryptedPublisherFields); err != nil {
		return nil, oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "decrypting publisher %s", id)
	}
	publisher, err := publishers.ModelToProto(&row)
	if err != nil {
		return nil, publishers.ErrPublisherInvalidData.Wrapf(ctx, err, "converting publisher %s to proto", id)
	}
	return publisher, nil
}

func (p *PluginService) pluginFor(ctx context.Context, publisherType string) (plugins.PublisherPlugin, error) {
	plugin, ok := p.plugins[publisherType]
	if !ok {
		return nil, publishers.ErrPublisherInvalidData.Errorf(ctx, "publisher type %q is not supported", publisherType)
	}
	return plugin, nil
}

func (p *PluginService) Publish(ctx context.Context, id uuid.UUID, event publisherv1.PublisherTriggerEvent, payload proto.Message, provider string) error {
	publisher, err := p.loadPublisher(ctx, id)
	if err != nil {
		return err
	}
	plugin, err := p.pluginFor(ctx, publisher.GetPublisherType())
	if err != nil {
		return err
	}
	if !plugins.SupportsEvent(plugin.Capabilities(), event) {
		return publishers.ErrPublisherUnsupported.Errorf(ctx, "%s publisher does not support event %s", publisher.GetPublisherType(), event)
	}
	if !plugins.SupportsProvider(plugin.Capabilities(), provider) {
		return publishers.ErrPublisherUnsupported.Errorf(ctx, "%s publisher does not support provider %s", publisher.GetPublisherType(), provider)
	}
	if err := publishers.ValidatePayload(event, payload); err != nil {
		return publishers.ErrPublisherInvalidData.Wrapf(ctx, err, "validating %s payload for publisher %s", event, id)
	}
	if err := plugin.Publish(ctx, publisher, event, payload); err != nil {
		return oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "publishing with publisher %s", id)
	}
	return nil
}

func (p *PluginService) PublishTo(ctx context.Context, publisherIDs []uuid.UUID, event publisherv1.PublisherTriggerEvent, payload proto.Message) error {
	sink, optedIn := publishers.TransactionalOutboxFromContext(ctx)
	if optedIn {
		if _, ok := dbsql.TxFromContext(ctx); !ok || sink == nil {
			return errors.New("transactional publisher outbox requires a transaction and sink")
		}
		// validate scope and root connection ownership, even before calling a sink.
		if _, _, _, err := p.db.Conn().BeginWork(ctx); err != nil {
			return err
		}
	} else if p.outbox != nil {
		sink = p.outbox
	}

	if err := publishers.ValidatePayload(event, payload); err != nil {
		return publishers.ErrPublisherInvalidData.Wrapf(ctx, err, "validating %s payload before enqueue", event)
	}

	payloadAny, err := anypb.New(payload)
	if err != nil {
		return publishers.ErrPublisherInvalidData.Wrapf(ctx, err, "packing %s payload into Any", event)
	}

	taskType := taskv1.TaskType_TASK_TYPE_PUBLISH.String()
	var errs error
	for _, publisherID := range publisherIDs {
		if publisherID == uuid.Nil {
			continue
		}

		taskPayload, err := protojson.Marshal(&taskv1.PublishTask{
			PublisherId: publisherID.String(),
			Payload:     payloadAny,
		})
		if err != nil {
			errs = oops.Join(errs, publishers.ErrPublisherInvalidData.Wrapf(ctx, err, "marshaling publish task for publisher %s", publisherID))
			continue
		}

		if sink != nil {
			if err := sink.Put(ctx, taskType, p.taskQueue, taskPayload); err != nil {
				return err
			}
			continue
		}
		task := asynq.NewTask(taskType, taskPayload,
			asynq.Queue(p.taskQueue),
			asynq.Retention(24*time.Hour),
		)
		if _, err := p.taskClient.EnqueueContext(ctx, task); err != nil {
			errs = oops.Join(errs, oopsie.In(publishers.ServiceName).Wrapf(ctx, err, "enqueuing publish task for publisher %s", publisherID))
		}
	}
	return errs
}

func (p *PluginService) TestPublisherConnection(ctx context.Context, publisher *publisherv1.Publisher) error {
	plugin, err := p.pluginFor(ctx, publisher.GetPublisherType())
	if err != nil {
		return err
	}
	return plugin.TestConnection(ctx, publisher)
}

func (p *PluginService) TestPublisherPublish(ctx context.Context, publisher *publisherv1.Publisher, event publisherv1.PublisherTriggerEvent) error {
	plugin, err := p.pluginFor(ctx, publisher.GetPublisherType())
	if err != nil {
		return err
	}
	if !plugins.SupportsEvent(plugin.Capabilities(), event) {
		return plugins.ErrUnsupportedEvent(publisher.GetPublisherType(), event)
	}
	payload, err := plugins.SyntheticPayload(event)
	if err != nil {
		return err
	}
	return plugin.Publish(ctx, publisher, event, payload)
}

func (p *PluginService) WithOutbox(outbox *Outbox) *PluginService { p.outbox = outbox; return p }
