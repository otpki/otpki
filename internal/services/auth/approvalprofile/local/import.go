package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportApprovalProfiles(ctx context.Context, page []*authPB.ApprovalProfile, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertApprovalProfilesBatchParams, 0, len(page))
	roles := make([]sqlDB.MassInsertApprovalProfileRolesBatchParams, 0, len(page))
	for _, v := range page {
		params, err := convertForImport(v)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)

		roleRows := convertRolesForImport(v)
		for _, r := range roleRows {
			roles = append(roles, *r)
		}
	}
	n, err := s.db.MassInsertApprovalProfilesBatch(ctx, all)
	if err != nil {
		return 0, err
	}
	_, err = s.db.MassInsertApprovalProfileRolesBatch(ctx, roles)
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) ExportApprovalProfiles(ctx context.Context, query *queryv1.PaginationRequest) ([]*authPB.ApprovalProfile, *queryv1.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(role_id ORDER BY role_id) FROM approval_profile_roles WHERE approval_profile_id = approval_profiles.id), '{}')::uuid[] AS approver_role_ids",
			// Explicitly leave out export of users and groups associations
		},
	}
	return paginate.ProtoPaginateExtended(ctx, s.db.Conn(), nil, "approval_profiles", query, approvalprofile.ModelToProtoWithAdditionalData, joinConfig)
}

func convertRolesForImport(prof *authPB.ApprovalProfile) []*sqlDB.MassInsertApprovalProfileRolesBatchParams {
	ids := prof.GetApproverRoleIdsUUID()
	rows := make([]*sqlDB.ApprovalProfileRole, 0, len(ids))
	for _, v := range ids {
		rows = append(rows, &sqlDB.ApprovalProfileRole{
			ApprovalProfileID: prof.GetIdUUID(),
			RoleID:            v,
		})
	}

	profRoles := make([]*sqlDB.MassInsertApprovalProfileRolesBatchParams, 0, len(rows))
	for _, v := range rows {
		profRoles = append(profRoles, &sqlDB.MassInsertApprovalProfileRolesBatchParams{
			ApprovalProfileID: v.ApprovalProfileID,
			RoleID:            v.RoleID,
		})
	}
	return profRoles
}

func convertForImport(p *authPB.ApprovalProfile) (*sqlDB.MassInsertApprovalProfilesBatchParams, error) {
	model, err := approvalprofile.ProtoToModel(p)
	if err != nil {
		return nil, err
	}
	return &sqlDB.MassInsertApprovalProfilesBatchParams{
		ID:                   model.ID,
		CreatedAt:            utils.PGXTimestamptz(new(p.GetCreatedAt().AsTime())),
		Name:                 model.Name,
		Description:          model.Description,
		NumApprovalsRequired: model.NumApprovalsRequired,
	}, nil
}
