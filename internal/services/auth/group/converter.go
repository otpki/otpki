package group

import (
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
)

func ModelToProto(groupModel *sqlDB.Group) (*authPB.Group, error) {
	native := &authPB.GroupNative{
		Id:          groupModel.ID,
		Name:        groupModel.Name,
		Description: groupModel.Description,
		CreatedAt:   groupModel.CreatedAt.Time,
		UpdatedAt:   groupModel.UpdatedAt.Time,
	}
	return native.ToProto()
}

func ProtoToModel(groupProto *authPB.Group) (*sqlDB.Group, error) {
	return &sqlDB.Group{
		ID:          groupProto.GetIdUUID(),
		Name:        groupProto.Name,
		Description: groupProto.Description,
	}, nil
}
