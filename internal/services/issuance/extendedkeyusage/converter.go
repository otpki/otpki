package extendedkeyusage

import (
	extPB "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ProtoToModel(proto *extPB.CustomExtKeyUsage) (*sqlDB.CustomExtendedKeyUsage, error) {
	return &sqlDB.CustomExtendedKeyUsage{
		ID:          proto.GetIdUUID(),
		Oid:         proto.Oid,
		Name:        proto.Name,
		Description: proto.Description,
	}, nil
}

func ModelToProto(eku *sqlDB.CustomExtendedKeyUsage) (*extPB.CustomExtKeyUsage, error) {
	return &extPB.CustomExtKeyUsage{
		Id:          eku.ID.String(),
		Oid:         eku.Oid,
		Name:        eku.Name,
		Description: eku.Description,
		CreatedAt:   timestamppb.New(eku.CreatedAt.Time),
		UpdatedAt:   timestamppb.New(eku.UpdatedAt.Time),
	}, nil
}
