package role

import (
	"github.com/otpki/otpki-pkg/helpers"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
)

func ModelToProto(roleModel *sqlDB.Role) (*authPB.Role, error) {
	native := &authPB.RoleNative{
		Id:          roleModel.ID,
		Name:        roleModel.Name,
		Description: roleModel.Description,
		SystemRole:  roleModel.SystemRole,
		Source:      authPB.RoleSource(roleModel.Source),
		CreatedAt:   roleModel.CreatedAt.Time,
		UpdatedAt:   roleModel.UpdatedAt.Time,
	}
	return native.ToProto()
}

func ProtoToModel(roleProto *authPB.Role) (*sqlDB.Role, error) {
	return &sqlDB.Role{
		ID:          roleProto.GetIdUUID(),
		Name:        roleProto.Name,
		Description: roleProto.Description,
		SystemRole:  roleProto.SystemRole,
		Source:      int32(roleProto.Source),
	}, nil
}

func PermissionModelToProto(permissionModel *sqlDB.Permission) (*authPB.Permission, error) {
	return &authPB.Permission{
		Id:           permissionModel.ID.String(),
		IsAllowed:    permissionModel.IsAllowed,
		ResourceType: authPB.Resource(permissionModel.ResourceType),
		ActionType:   authPB.Action(permissionModel.ActionType),
		ObjectId:     helpers.NullUUIDToString(permissionModel.ObjectID),
		RoleId:       permissionModel.RoleID.String(),
	}, nil
}

func PermissionProtoToModel(permissionProto *authPB.Permission) (*sqlDB.Permission, error) {
	return &sqlDB.Permission{
		ID:           permissionProto.GetIdUUID(),
		RoleID:       permissionProto.GetRoleIdUUID(),
		IsAllowed:    permissionProto.IsAllowed,
		ResourceType: int32(permissionProto.ResourceType),
		ActionType:   int32(permissionProto.ActionType),
		ObjectID:     permissionProto.GetObjectIdUUID(),
	}, nil
}
