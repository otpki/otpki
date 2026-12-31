package endentityprofile

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	profilepb "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// BootstrapEndEntityProfile inserts the well-known "empty" end-entity
	// profile if it does not already exist. Unauthenticated: only invoked from
	// startup wiring against the local store.
	BootstrapEndEntityProfile(ctx context.Context) error

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_CREATE
	ImportEndEntityProfiles(ctx context.Context, page []*profilepb.EndEntityProfile, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportEndEntityProfiles(ctx context.Context, query *queryPB.PaginationRequest) ([]*profilepb.EndEntityProfile, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_CREATE
	CreateEndEntityProfile(ctx context.Context, prof *profilepb.EndEntityProfile) (uuid.UUID, error)

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetEndEntityProfile(ctx context.Context, id uuid.UUID) (*profilepb.EndEntityProfile, error)

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_READ
	// @cache:get key=name
	GetEndEntityProfileByName(ctx context.Context, name string) (*profilepb.EndEntityProfile, error)

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_UPDATE,object_id=prof.GetIdUUID()
	UpdateEndEntityProfile(ctx context.Context, prof *profilepb.EndEntityProfile, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_DELETE,object_id=id
	DeleteEndEntityProfile(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_END_ENTITY_PROFILE,action=ACTION_READ,list_id=id
	// @cache:skip
	GetEndEntityProfileList(ctx context.Context, query *queryPB.PaginationRequest) ([]*profilepb.EndEntityProfile, *queryPB.PaginationResponse, error)
}
