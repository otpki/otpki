package approvalprofile

import (
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/pgx/utils"
)

func ModelToProto(model *sqlDB.ApprovalProfile, roleIDs, groupIDs, userIDs []uuid.UUID) (*authPB.ApprovalProfile, error) {
	native := &authPB.ApprovalProfileNative{
		Id:                   model.ID,
		Name:                 model.Name,
		Description:          model.Description,
		NumApprovalsRequired: model.NumApprovalsRequired,
		ApproverRoleIds:      roleIDs,
		ApproverGroupIds:     groupIDs,
		ApproverUserIds:      userIDs,
		CreatedAt:            model.CreatedAt.Time,
		UpdatedAt:            model.UpdatedAt.Time,
	}
	return native.ToProto()
}

func ProtoToModel(profile *authPB.ApprovalProfile) (*sqlDB.ApprovalProfile, error) {
	native, err := profile.ToNative()
	if err != nil {
		return nil, err
	}
	return &sqlDB.ApprovalProfile{
		ID:                   native.Id,
		Name:                 native.Name,
		Description:          native.Description,
		NumApprovalsRequired: native.NumApprovalsRequired,
	}, nil
}

func ModelToProtoWithAdditionalData(model *sqlDB.ApprovalProfile, additionalData map[string]any) (*authPB.ApprovalProfile, error) {
	roleIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["approver_role_ids"])
	groupIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["approver_group_ids"])
	userIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["approver_user_ids"])
	return ModelToProto(model, roleIDs, groupIDs, userIDs)
}
