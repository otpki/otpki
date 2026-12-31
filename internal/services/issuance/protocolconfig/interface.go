package protocolconfig

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	protocolConfigPB "github.com/otpki/otpki/gen/otpki/common/core/protocol_config/v1"
)

const ServiceName = "protocol-config"

type Store interface {
	CreateProtocolConfig(context.Context, *protocolConfigPB.ProtocolConfig) (uuid.UUID, error)
	GetProtocolConfig(context.Context, uuid.UUID, string) (*protocolConfigPB.ProtocolConfig, error)
	GetProtocolConfigByName(context.Context, string, string) (*protocolConfigPB.ProtocolConfig, error)
	UpdateProtocolConfig(context.Context, *protocolConfigPB.ProtocolConfig) error
	DeleteProtocolConfig(context.Context, uuid.UUID, string) error
	GetProtocolConfigList(context.Context, string, *queryPB.PaginationRequest) ([]*protocolConfigPB.ProtocolConfig, *queryPB.PaginationResponse, error)
}

type Validator func(context.Context, *protocolConfigPB.ProtocolConfig, Store) error
