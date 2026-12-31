package publishers

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	publisherPb "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// Executor executes a single publisher synchronously. It is used internally by the
// publish task worker, not exposed to public callers.
type Executor interface {
	Publish(ctx context.Context, id uuid.UUID, event publisherPb.PublisherTriggerEvent, payload proto.Message, provider string) error
}

// Publisher Service: Invoke publisher by id
type Service interface {
	// PublishTo enqueues a PublishTask for each target publisher and returns immediately.
	// No auth annotation, the auth wrapper passes through, letting internal services schedule
	// publish work without requiring a separate publisher permission. the task, once executed, will call Executor.Publish synchronously.
	PublishTo(ctx context.Context, publisherIDs []uuid.UUID, event publisherPb.PublisherTriggerEvent, payload proto.Message) error
	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_READ
	TestPublisherConnection(ctx context.Context, publisher *publisherPb.Publisher) error
	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_READ
	TestPublisherPublish(ctx context.Context, publisher *publisherPb.Publisher, trigger publisherPb.PublisherTriggerEvent) error
}

type Store interface {
	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_CREATE
	ImportPublishers(ctx context.Context, page []*publisherPb.Publisher, dryRun bool) (int64, error)
	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportPublishers(ctx context.Context, query *queryv1.PaginationRequest) ([]*publisherPb.Publisher, *queryv1.PaginationResponse, error)

	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_CREATE
	CreatePublisher(ctx context.Context, publisher *publisherPb.Publisher) (uuid.UUID, error)

	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetPublisher(ctx context.Context, id uuid.UUID) (*publisherPb.Publisher, error)

	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_UPDATE,object_id=publisher.GetIdUUID()
	UpdatePublisher(ctx context.Context, publisher *publisherPb.Publisher, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_DELETE,object_id=id
	DeletePublisher(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_PUBLISHER,action=ACTION_READ,list_id=id
	// @cache:skip
	GetPublisherList(ctx context.Context, query *queryv1.PaginationRequest) ([]*publisherPb.Publisher, *queryv1.PaginationResponse, error)
}
