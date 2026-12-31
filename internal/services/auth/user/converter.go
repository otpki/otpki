package user

import (
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/pkg/pgx/utils"
)

func ModelToProto(userModel *sqlDB.User, groupIDs, roleIDs []uuid.UUID) (*authPB.User, error) {
	native := &authPB.UserNative{
		Id:           userModel.ID,
		Username:     userModel.Username,
		FirstName:    userModel.FirstName,
		LastName:     userModel.LastName,
		Email:        userModel.Email,
		Description:  userModel.Description,
		Disabled:     userModel.Disabled,
		IsSystemUser: userModel.IsSystemUser,
		OidcIssuer:   userModel.OidcIssuer,
		OidcSubject:  userModel.OidcSubject,
		Groups:       groupIDs,
		Roles:        roleIDs,
		CreatedAt:    userModel.CreatedAt.Time,
		UpdatedAt:    userModel.UpdatedAt.Time,
	}
	return native.ToProto()
}

func ProtoToModel(userProto *authPB.User) (*sqlDB.User, error) {
	return &sqlDB.User{
		ID:           userProto.GetIdUUID(),
		Username:     userProto.Username,
		FirstName:    userProto.FirstName,
		LastName:     userProto.LastName,
		Email:        userProto.Email,
		Description:  userProto.Description,
		Disabled:     userProto.Disabled,
		IsSystemUser: userProto.IsSystemUser,
		OidcIssuer:   userProto.OidcIssuer,
		OidcSubject:  userProto.OidcSubject,
	}, nil
}

func ModelToProtoWithAdditionalData(prof *sqlDB.User, additionalData map[string]any) (*authPB.User, error) {
	groupIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["groups"])
	roleIDs := utils.AnySliceToSlice[uuid.UUID](additionalData["roles"])

	return ModelToProto(prof, groupIDs, roleIDs)
}
