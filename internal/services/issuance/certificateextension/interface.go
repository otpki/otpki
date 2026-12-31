package certificateextension

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	extPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_CREATE
	ImportCertificateExtensions(ctx context.Context, page []*extPB.CustomCertificateExtension, dryRun bool) (int64, error)
	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_READ,list_id=id
	ExportCertificateExtensions(ctx context.Context, query *queryPB.PaginationRequest) ([]*extPB.CustomCertificateExtension, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_CREATE
	CreateCustomCertificateExtension(ctx context.Context, certExtMsg *extPB.CustomCertificateExtension) (uuid.UUID, error)

	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_READ,object_id=id
	GetCustomCertificateExtension(ctx context.Context, id uuid.UUID) (*extPB.CustomCertificateExtension, error)

	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_READ,list_id=id
	GetCustomCertificateExtensionList(ctx context.Context, query *queryPB.PaginationRequest) ([]*extPB.CustomCertificateExtension, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_UPDATE,object_id=data.GetIdUUID()
	UpdateCustomCertificateExtension(ctx context.Context, data *extPB.CustomCertificateExtension, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_DELETE,object_id=id
	DeleteCustomCertificateExtension(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_CERTIFICATE_EXTENSION,action=ACTION_READ
	GetCustomCertificateExtensions(ctx context.Context, ids []uuid.UUID) ([]*extPB.CustomCertificateExtension, error)
}
