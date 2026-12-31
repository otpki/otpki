package local

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/otpki/otpki-pkg/oopsie"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
)

// SaveEndEntityKeyRecoveryData archives PKCS#8 private key material for key
// recovery. The material is encrypted with the environment token before it is
// persisted, mirroring how cleartext end entity passwords are stored.
func (s *Store) SaveEndEntityKeyRecoveryData(ctx context.Context, data *eePB.EndEntityKeyRecoveryData) (uuid.UUID, error) {
	if data == nil || len(data.GetKeyData()) == 0 {
		return uuid.Nil, endentity.ErrEndEntityInvalidData.New(ctx, "key recovery data requires key material")
	}
	if data.GetEndEntityIdUUID() == uuid.Nil {
		return uuid.Nil, endentity.ErrEndEntityInvalidData.New(ctx, "key recovery data requires an end entity")
	}
	model, err := endentity.KeyRecoveryDataProtoToModel(ctx, data)
	if err != nil {
		return uuid.Nil, err
	}
	if model.ID == uuid.Nil {
		model.ID = uuid.Must(uuid.NewV7())
	}
	model.KeyData, err = envcrypto.EncryptBytes(ctx, model.KeyData, s.envCryptoSvc, "end entity key recovery data")
	if err != nil {
		return uuid.Nil, oopsie.In(endentity.ServiceName).Wrap(ctx, err)
	}
	id, err := s.db.InsertEndEntityKeyRecoveryData(ctx, sqlDB.InsertEndEntityKeyRecoveryDataParams{
		ID:            model.ID,
		EndEntityID:   model.EndEntityID,
		CertificateID: model.CertificateID,
		KeyType:       model.KeyType,
		KeyData:       model.KeyData,
	})
	if err != nil {
		return uuid.Nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "saving key recovery data for end entity %s", data.GetEndEntityId())
	}
	return id, nil
}

func (s *Store) decryptKeyRecoveryData(ctx context.Context, model *sqlDB.EndEntityKeyRecoveryDatum) (*eePB.EndEntityKeyRecoveryData, error) {
	keyData, err := envcrypto.DecryptBytes(ctx, model.KeyData, s.envCryptoSvc, "end entity key recovery data")
	if err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decrypting key recovery data %s", model.ID)
	}
	return endentity.KeyRecoveryDataModelToProto(model, keyData)
}

func (s *Store) GetEndEntityKeyRecoveryData(ctx context.Context, id uuid.UUID) (*eePB.EndEntityKeyRecoveryData, error) {
	model, err := s.db.SelectEndEntityKeyRecoveryData(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "selecting key recovery data %s", id)
		}
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting key recovery data %s", id)
	}
	return s.decryptKeyRecoveryData(ctx, &model)
}

func (s *Store) GetLatestEndEntityKeyRecoveryData(ctx context.Context, endEntityID uuid.UUID) (*eePB.EndEntityKeyRecoveryData, error) {
	model, err := s.db.SelectLatestEndEntityKeyRecoveryData(ctx, endEntityID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "no key recovery data for end entity %s", endEntityID)
		}
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting key recovery data for end entity %s", endEntityID)
	}
	return s.decryptKeyRecoveryData(ctx, &model)
}

func (s *Store) GetEndEntityKeyRecoveryDataList(ctx context.Context, endEntityID uuid.UUID) ([]*eePB.EndEntityKeyRecoveryData, error) {
	models, err := s.db.SelectEndEntityKeyRecoveryDataByEndEntityID(ctx, endEntityID)
	if err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting key recovery data for end entity %s", endEntityID)
	}
	result := make([]*eePB.EndEntityKeyRecoveryData, 0, len(models))
	for i := range models {
		data, err := endentity.KeyRecoveryDataModelToProto(&models[i], nil)
		if err != nil {
			return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "converting key recovery data %s", models[i].ID)
		}
		result = append(result, data)
	}
	return result, nil
}

func (s *Store) DeleteEndEntityKeyRecoveryData(ctx context.Context, endEntityID uuid.UUID, id uuid.UUID) error {
	model, err := s.db.SelectEndEntityKeyRecoveryData(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "selecting key recovery data %s", id)
		}
		return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting key recovery data %s", id)
	}
	if model.EndEntityID != endEntityID {
		return endentity.ErrEndEntityNotFound.Errorf(ctx, "key recovery data %s does not belong to end entity %s", id, endEntityID)
	}
	if err := s.db.DeleteEndEntityKeyRecoveryData(ctx, id); err != nil {
		return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "deleting key recovery data %s", id)
	}
	return nil
}
