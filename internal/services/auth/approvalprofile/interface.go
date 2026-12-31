package approvalprofile

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_CREATE
	ImportApprovalProfiles(ctx context.Context, page []*authPB.ApprovalProfile, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportApprovalProfiles(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.ApprovalProfile, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_CREATE
	CreateApprovalProfile(ctx context.Context, profile *authPB.ApprovalProfile) (uuid.UUID, error)

	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetApprovalProfile(ctx context.Context, id uuid.UUID) (*authPB.ApprovalProfile, error)

	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_UPDATE,object_id=profile.GetIdUUID()
	UpdateApprovalProfile(ctx context.Context, profile *authPB.ApprovalProfile, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_DELETE,object_id=id
	DeleteApprovalProfile(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_APPROVAL_PROFILE,action=ACTION_READ,list_id=id
	// @cache:skip
	GetApprovalProfileList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.ApprovalProfile, *queryPB.PaginationResponse, error)
}
