package local

import (
	"context"
	"errors"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	extPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/issuance/certificateextension"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db database.Querier
}

func NewStore(db database.Querier) *Store {
	return &Store{db: db}
}

func (s *Store) CreateCustomCertificateExtension(ctx context.Context, certExtMsg *extPB.CustomCertificateExtension) (uuid.UUID, error) {
	// Validate OID format
	if _, err := converters.StringToOID(certExtMsg.Oid); err != nil {
		return uuid.UUID{}, certificateextension.ErrCertificateExtensionInvalidData.Wrapf(ctx, err, "validating certificate extension OID")
	}

	// Validate the value based on the encoding type
	if err := certificateextension.ValidateExtensionValue(ctx, certExtMsg.Value, certExtMsg.ValueEncoding); err != nil {
		return uuid.UUID{}, certificateextension.ErrCertificateExtensionInvalidData.Wrapf(ctx, err, "validating certificate extension value for encoding %s", certExtMsg.ValueEncoding.String())
	}

	// convert to a model template
	model, err := certificateextension.ProtoToModel(certExtMsg)
	if err != nil {
		return uuid.UUID{}, certificateextension.ErrCertificateExtensionInvalidData.Wrap(ctx, err)
	}

	// create the extension
	id, err := s.db.InsertCustomCertificateExtension(ctx, sqlDB.CustomCertificateExtensionToInsertParams(model))
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.UUID{}, certificateextension.ErrCertificateExtensionAlreadyExists.Wrap(ctx, err)
		}
		return uuid.UUID{}, oopsie.In(certificateextension.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) GetCustomCertificateExtension(ctx context.Context, id uuid.UUID) (*extPB.CustomCertificateExtension, error) {
	ext, err := s.db.SelectCustomCertificateExtension(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, certificateextension.ErrCertificateExtensionNotFound.Wrapf(ctx, err, "selecting certificate extension %s", id)
		}
		return nil, oopsie.In(certificateextension.ServiceName).Wrapf(ctx, err, "selecting certificate extension %s", id)
	}
	protoExt, err := certificateextension.ModelToProto(&ext)
	if err != nil {
		return nil, oopsie.In(certificateextension.ServiceName).Wrapf(ctx, err, "converting certificate extension %s to proto", id)
	}
	return protoExt, nil
}

func (s *Store) GetCustomCertificateExtensionList(ctx context.Context, query *queryPB.PaginationRequest) ([]*extPB.CustomCertificateExtension, *queryPB.PaginationResponse, error) {
	return paginate.ProtoPaginate(
		ctx,
		s.db.Conn(),
		nil,
		"custom_certificate_extensions",
		query,
		certificateextension.ModelToProto,
	)
}

func (s *Store) UpdateCustomCertificateExtension(ctx context.Context, data *extPB.CustomCertificateExtension, updateMask *fieldmaskpb.FieldMask) error {
	var foundValue, foundEncoding bool

	// if the mask is nil, we treat it as a full update
	if updateMask == nil {
		foundValue = true
		foundEncoding = true
	} else {
		for _, path := range updateMask.Paths {
			switch path {
			case "value":
				foundValue = true
			case "value_encoding":
				foundEncoding = true
			}
		}
	}

	if foundValue != foundEncoding {
		return certificateextension.ErrCertificateExtensionInvalidData.Errorf(ctx, "value_encoding and value must be updated at the same time for certificate extension %s", data.GetIdUUID())
	}
	if foundValue {
		if err := certificateextension.ValidateExtensionValue(ctx, data.Value, data.ValueEncoding); err != nil {
			return certificateextension.ErrCertificateExtensionInvalidData.Wrapf(ctx, err, "validating certificate extension %s value for encoding %s", data.Id, data.ValueEncoding.String())
		}
	}

	model, err := certificateextension.ProtoToModel(data)
	if err != nil {
		return certificateextension.ErrCertificateExtensionInvalidData.Wrap(ctx, err)
	}

	// update in database
	_, err = s.db.UpdateCustomCertificateExtension(ctx, sqlDB.CustomCertificateExtensionToUpdateParams(model, updateMask))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return certificateextension.ErrCertificateExtensionNotFound.Wrapf(ctx, err, "updating certificate extension %s", data.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return certificateextension.ErrCertificateExtensionAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(certificateextension.ServiceName).Wrapf(ctx, err, "updating certificate extension %s", data.GetIdUUID())
	}
	return nil
}

func (s *Store) DeleteCustomCertificateExtension(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteCustomCertificateExtension(ctx, id); err != nil {
		return oopsie.In(certificateextension.ServiceName).Wrapf(ctx, err, "deleting certificate extension %s", id)
	}
	return nil
}

func (s *Store) GetCustomCertificateExtensions(ctx context.Context, ids []uuid.UUID) ([]*extPB.CustomCertificateExtension, error) {
	exts, err := s.db.SelectManyCustomCertificateExtensions(ctx, ids)
	if err != nil {
		return nil, oopsie.In(certificateextension.ServiceName).Wrap(ctx, err)
	}
	var result []*extPB.CustomCertificateExtension
	for _, ext := range exts {
		protoExt, err := certificateextension.ModelToProto(&ext)
		if err != nil {
			return nil, oopsie.In(certificateextension.ServiceName).Wrapf(ctx, err, "converting certificate extension %s to proto", ext.ID)
		}
		result = append(result, protoExt)
	}
	return result, nil
}
