package certificateprofile

import (
	"context"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	profilepb "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store interface {
	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_CREATE
	ImportCertificateProfiles(ctx context.Context, page []*profilepb.CertificateProfile, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportCertificateProfiles(ctx context.Context, query *queryPB.PaginationRequest) ([]*profilepb.CertificateProfile, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_CREATE
	CreateCertificateProfile(ctx context.Context, prof *profilepb.CertificateProfile) (uuid.UUID, error)

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetCertificateProfile(ctx context.Context, id uuid.UUID) (*profilepb.CertificateProfile, error)

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_READ
	// @cache:get key=name
	GetCertificateProfileByName(ctx context.Context, name string) (*profilepb.CertificateProfile, error)

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_UPDATE,object_id=prof.GetIdUUID()
	UpdateCertificateProfile(ctx context.Context, prof *profilepb.CertificateProfile, updateMask *fieldmaskpb.FieldMask) error

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_DELETE,object_id=id
	DeleteCertificateProfile(ctx context.Context, id uuid.UUID) error

	// @auth:resource=RESOURCE_CERTIFICATE_PROFILE,action=ACTION_READ,list_id=id
	// @cache:skip
	GetCertificateProfileList(ctx context.Context, query *queryPB.PaginationRequest) ([]*profilepb.CertificateProfile, *queryPB.PaginationResponse, error)
}
