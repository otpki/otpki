package workitem

import (
	"context"
	"fmt"

	uuid "github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(ctx context.Context, model *sqlDB.WorkItem) (*authPB.WorkItem, error) {
	pendingData, err := UnmarshalPendingDataBlob(ctx, model.PendingData)
	if err != nil {
		return nil, err
	}
	return &authPB.WorkItem{
		Id:                model.ID.String(),
		ApprovalProfileId: model.ApprovalProfileID.String(),
		ResourceType:      authPB.Resource(model.ResourceType),
		ResourceId:        model.ResourceID.String(),
		PendingData:       pendingData,
		Description:       model.Description,
		Status:            authPB.WorkItemStatus(model.Status),
		StatusReason:      model.StatusReason,
		CreatedAt:         timestamppb.New(model.CreatedAt.Time),
		UpdatedAt:         timestamppb.New(model.UpdatedAt.Time),
	}, nil
}

func ModelToProtoWithApprovals(ctx context.Context, model *sqlDB.WorkItem, approvals []sqlDB.WorkItemApproval) (*authPB.WorkItem, error) {
	proto, err := ModelToProto(ctx, model)
	if err != nil {
		return nil, err
	}
	for _, a := range approvals {
		proto.Approvals = append(proto.Approvals, &authPB.WorkItemApproval{
			UserId:    a.UserID.String(),
			Username:  a.Username,
			CreatedAt: timestamppb.New(a.CreatedAt.Time),
		})
	}
	return proto, nil
}

// ProtoToModel converts a WorkItem protobuf into a database model.
func ProtoToModel(ctx context.Context, wi *authPB.WorkItem) (*sqlDB.WorkItem, error) {
	if wi == nil {
		return nil, fmt.Errorf("work item is nil")
	}
	pendingData, err := MarshalPendingDataBlob(ctx, wi.PendingData)
	if err != nil {
		return nil, err
	}
	status := int32(wi.GetStatus())
	if status == 0 {
		status = int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING)
	}
	return &sqlDB.WorkItem{
		ApprovalProfileID: wi.GetApprovalProfileIdUUID(),
		ResourceType:      int32(wi.GetResourceType()),
		ResourceID:        wi.GetResourceIdUUID(),
		PendingData:       pendingData,
		Description:       wi.GetDescription(),
		Status:            status,
	}, nil
}

// ProtoToWorkItemApproval builds a WorkItemApproval model from a work item ID and user.
func ProtoToWorkItemApproval(workItemID uuid.UUID, user *authPB.User) *sqlDB.WorkItemApproval {
	if user == nil {
		return &sqlDB.WorkItemApproval{WorkItemID: workItemID}
	}
	return &sqlDB.WorkItemApproval{
		WorkItemID: workItemID,
		UserID:     user.GetIdUUID(),
		Username:   user.GetUsername(),
	}
}
