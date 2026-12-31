package local

import (
	"context"

	queryv1 "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/role"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/pgprotopaginate/paginate"
)

func (s *Store) ImportRoles(ctx context.Context, page []*authPB.Role, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertRolesBatchParams, 0, len(page))
	for _, v := range page {
		params, err := convertForImport(v)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)
	}
	return s.db.MassInsertRolesBatch(ctx, all)
}

func (s *Store) ImportPermissions(ctx context.Context, page []*authPB.Permission, _ bool) (int64, error) {
	all := make([]sqlDB.MassInsertPermissionsBatchParams, 0, len(page))
	for index, v := range page {
		if err := s.permissions.ValidatePermission(v); err != nil {
			return 0, role.ErrRoleInvalidData.Wrapf(ctx, err, "invalid imported permission at index %d", index)
		}
		params, err := convertPermsForImport(v)
		if err != nil {
			return 0, err
		}
		all = append(all, *params)
	}
	return s.db.MassInsertPermissionsBatch(ctx, all)
}

func (s *Store) ExportRoles(ctx context.Context, query *queryv1.PaginationRequest) ([]*authPB.Role, *queryv1.PaginationResponse, error) {
	query.Filters = append(query.Filters, &queryv1.Filter{
		Column:   "system_role",
		Operator: queryv1.FilterOperator_FILTER_OPERATOR_NOT_EQUALS, // Export only non-system roles
		Values:   []*queryv1.FilterValue{{BoolValue: true}},
	})
	return paginate.ProtoPaginate(ctx, s.db.Conn(), nil, "roles", query, role.ModelToProto)
}

func (s *Store) ExportPermissions(ctx context.Context, query *queryv1.PaginationRequest) ([]*authPB.Permission, *queryv1.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		Joins: []string{
			"INNER JOIN roles AS r ON r.id=permissions.role_id AND r.system_role=false",
		},
	}
	return paginate.ProtoPaginateExtended(ctx, s.db.Conn(), nil, "permissions", query, permissionExportExtended, joinConfig)
}

func convertForImport(p *authPB.Role) (*sqlDB.MassInsertRolesBatchParams, error) {
	model, err := role.ProtoToModel(p)
	if err != nil {
		return nil, err
	}
	return &sqlDB.MassInsertRolesBatchParams{
		ID:          model.ID,
		CreatedAt:   utils.PGXTimestamptz(new(p.GetCreatedAt().AsTime())),
		Name:        model.Name,
		Description: model.Description,
		SystemRole:  model.SystemRole,
		Source:      model.Source,
	}, nil
}

func convertPermsForImport(p *authPB.Permission) (*sqlDB.MassInsertPermissionsBatchParams, error) {
	model, err := role.PermissionProtoToModel(p)
	if err != nil {
		return nil, err
	}
	return &sqlDB.MassInsertPermissionsBatchParams{
		ID:           model.ID,
		RoleID:       model.RoleID,
		IsAllowed:    model.IsAllowed,
		ResourceType: model.ResourceType,
		ActionType:   model.ActionType,
		ObjectID:     model.ObjectID,
	}, nil
}

func permissionExportExtended(m1 *sqlDB.Permission, _ map[string]any) (*authPB.Permission, error) {
	return role.PermissionModelToProto(m1)
}
