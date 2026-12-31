package protocolconfig

import (
	protocolConfigPB "github.com/otpki/otpki/gen/otpki/common/core/protocol_config/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/samber/oops"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(model *sqlDB.ProtocolConfig) (*protocolConfigPB.ProtocolConfig, error) {
	data := &anypb.Any{}
	if err := proto.Unmarshal(model.ConfigData, data); err != nil {
		return nil, err
	}
	return &protocolConfigPB.ProtocolConfig{
		Id:           model.ID.String(),
		Name:         model.Name,
		Description:  model.Description,
		ProtocolType: model.ProtocolType,
		ConfigData:   data,
		CreatedAt:    timestamppb.New(model.CreatedAt.Time),
		UpdatedAt:    timestamppb.New(model.UpdatedAt.Time),
	}, nil
}

func MarshalConfigData(config *protocolConfigPB.ProtocolConfig) ([]byte, error) {
	return proto.Marshal(config.GetConfigData())
}

// RecordToModel converts a ProtocolConfig protobuf into a database model.
func RecordToModel(config *protocolConfigPB.ProtocolConfig) (*sqlDB.ProtocolConfig, error) {
	if config == nil {
		return nil, oops.New("protocol config is nil")
	}
	data, err := MarshalConfigData(config)
	if err != nil {
		return nil, err
	}
	return &sqlDB.ProtocolConfig{
		Name:         config.GetName(),
		Description:  config.GetDescription(),
		ProtocolType: config.GetProtocolType(),
		ConfigData:   data,
	}, nil
}
