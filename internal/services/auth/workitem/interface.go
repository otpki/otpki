package workitem

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

type Store interface {
	// @auth:resource=RESOURCE_WORK_ITEM,action=ACTION_CREATE
	CreateWorkItem(ctx context.Context, workItem *authPB.WorkItem) (uuid.UUID, error)

	// @auth:resource=RESOURCE_WORK_ITEM,action=ACTION_READ,object_id=id
	// Approval polling must observe terminal states even when a pending read overlaps invalidation.
	// @cache:skip
	GetWorkItem(ctx context.Context, id uuid.UUID) (*authPB.WorkItem, error)

	// @auth:resource=RESOURCE_WORK_ITEM,action=ACTION_READ,list_id=id
	// @cache:skip
	GetWorkItemList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.WorkItem, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_WORK_ITEM,action=ACTION_UPDATE,object_id=id
	UpdateWorkItemPendingData(ctx context.Context, id uuid.UUID, pendingData *anypb.Any) (*authPB.WorkItem, error)

	// @auth:resource=RESOURCE_WORK_ITEM,action=ACTION_UPDATE,object_id=id
	ApproveWorkItem(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_WORK_ITEM,action=ACTION_UPDATE,object_id=id
	RejectWorkItem(ctx context.Context, id uuid.UUID) error

	// result depends on the caller identity in ctx, not the params.
	// caching would share approver verdicts across principals
	// @cache:skip
	IsCurrentUserValidApprover(ctx context.Context, approvalProfileID uuid.UUID) (bool, error)

	// @cache:get key=resourceType,resourceID,status
	CountWorkItemsByResourceAndStatus(ctx context.Context, resourceType authPB.Resource, resourceID uuid.UUID, status authPB.WorkItemStatus) (int64, error)
}
