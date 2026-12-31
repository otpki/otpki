package local

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store {
	return &Store{db: db}
}

func (s *Store) CreateApprovalProfile(ctx context.Context, profileProto *authPB.ApprovalProfile) (uuid.UUID, error) {
	model, err := approvalprofile.ProtoToModel(profileProto)
	if err != nil {
		return uuid.UUID{}, err
	}
	insertParam := sqlDB.ApprovalProfileToInsertParams(model)
	insertParam.ApproverRoleIds = profileProto.GetApproverRoleIdsUUID()
	insertParam.ApproverGroupIds = profileProto.GetApproverGroupIdsUUID()
	insertParam.ApproverUserIds = profileProto.GetApproverUserIdsUUID()
	return s.db.InsertApprovalProfile(ctx, insertParam)
}

func (s *Store) GetApprovalProfile(ctx context.Context, id uuid.UUID) (*authPB.ApprovalProfile, error) {
	row, err := s.db.SelectApprovalProfile(ctx, id)
	if err != nil {
		return nil, err
	}
	return approvalprofile.ModelToProto(&row.ApprovalProfile, row.ApproverRoleIds, row.ApproverGroupIds, row.ApproverUserIds)
}

func (s *Store) UpdateApprovalProfile(ctx context.Context, profileProto *authPB.ApprovalProfile, updateMask *fieldmaskpb.FieldMask) error {
	model, err := approvalprofile.ProtoToModel(profileProto)
	if err != nil {
		return oopsie.Errorf(ctx, "error converting proto to model: %w", err)
	}
	updateParam := sqlDB.ApprovalProfileToUpdateParams(model, updateMask)
	updateParam.ApproverRoleIds = profileProto.GetApproverRoleIdsUUID()
	updateParam.ApproverGroupIds = profileProto.GetApproverGroupIdsUUID()
	updateParam.ApproverUserIds = profileProto.GetApproverUserIdsUUID()

	updatedFieldMask, err := utils.BuildConditionalFieldMask(updateMask, updateParam.FieldMask, []string{"approver_role_ids", "approver_group_ids", "approver_user_ids"})
	if err != nil {
		return oopsie.Errorf(ctx, "error building field mask: %w", err)
	}
	updateParam.FieldMask = updatedFieldMask

	_, err = s.db.UpdateApprovalProfile(ctx, updateParam)
	return err
}

func (s *Store) DeleteApprovalProfile(ctx context.Context, id uuid.UUID) error {
	return s.db.DeleteApprovalProfile(ctx, id)
}

func (s *Store) GetApprovalProfileList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.ApprovalProfile, *queryPB.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(role_id) FROM approval_profile_roles WHERE approval_profile_id = approval_profiles.id), '{}')::uuid[] AS approver_role_ids",
			"COALESCE((SELECT ARRAY_AGG(group_id) FROM approval_profile_groups WHERE approval_profile_id = approval_profiles.id), '{}')::uuid[] AS approver_group_ids",
			"COALESCE((SELECT ARRAY_AGG(user_id) FROM approval_profile_users WHERE approval_profile_id = approval_profiles.id), '{}')::uuid[] AS approver_user_ids",
		},
	}

	return paginate.ProtoPaginateExtended(
		ctx,
		s.db.Conn(),
		nil,
		"approval_profiles",
		query,
		approvalprofile.ModelToProtoWithAdditionalData,
		joinConfig,
	)
}
