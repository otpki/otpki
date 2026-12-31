package publishers

import (
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(model *sqlDB.Publisher) (*publisherv1.Publisher, error) {
	var configData *anypb.Any
	if len(model.ConfigData) > 0 {
		configData = &anypb.Any{}
		if err := proto.Unmarshal(model.ConfigData, configData); err != nil {
			return nil, err
		}
	}
	return &publisherv1.Publisher{
		Id:            model.ID.String(),
		Name:          model.Name,
		Description:   model.Description,
		PublisherType: model.PublisherType,
		ConfigData:    configData,
		CreatedAt:     timestamppb.New(model.CreatedAt.Time),
		UpdatedAt:     timestamppb.New(model.UpdatedAt.Time),
	}, nil
}

func ProtoToModel(publisher *publisherv1.Publisher) (*sqlDB.Publisher, error) {
	var configData []byte
	if publisher.GetConfigData() != nil {
		var err error
		configData, err = proto.Marshal(publisher.GetConfigData())
		if err != nil {
			return nil, err
		}
	}
	return &sqlDB.Publisher{
		ID:            publisher.GetIdUUID(),
		Name:          publisher.GetName(),
		Description:   publisher.GetDescription(),
		PublisherType: publisher.GetPublisherType(),
		ConfigData:    configData,
	}, nil
}
