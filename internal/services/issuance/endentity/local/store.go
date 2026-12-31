package local

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/otpki/otpki-pkg/oopsie"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	publisherPB "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	"github.com/otpki/otpki/internal/services/issuance/endentity/apply"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/otpki/otpki/pkg/pgx/utils"
	"github.com/otpki/otpki/pkg/tenancy"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

type Store struct {
	db               database.Querier
	eeProfStore      endentityprofile.Store
	certProfStore    certificateprofile.Store
	envCryptoSvc     envcrypto.Service
	publisherService publishers.Service
}

func NewStore(db database.Querier, envCryptoSvc envcrypto.Service, eeProfStore endentityprofile.Store, certProfStore certificateprofile.Store, publisherService publishers.Service) *Store {
	return &Store{
		db:               db,
		envCryptoSvc:     envCryptoSvc,
		eeProfStore:      eeProfStore,
		certProfStore:    certProfStore,
		publisherService: publisherService,
	}
}

func (s *Store) CreateEndEntity(ctx context.Context, value *eePB.EndEntity) (uuid.UUID, error) {
	value, err := applyProfiles(ctx, value, s.eeProfStore, s.certProfStore)
	if err != nil {
		return uuid.Nil, err
	}
	if value.GetIdUUID() == uuid.Nil {
		value.Id = uuid.Must(uuid.NewV7()).String()
	}
	if value.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_UNSPECIFIED {
		value.Status = eePB.EndEntityStatus_END_ENTITY_STATUS_NEW
	}

	model, err := endentity.ProtoToModel(ctx, value, true)
	if err != nil {
		return uuid.Nil, err
	}
	if err := endentity.EncryptPassword(ctx, s.envCryptoSvc, model); err != nil {
		return uuid.Nil, oopsie.In(endentity.ServiceName).Wrap(ctx, err)
	}
	params := sqlDB.EndEntityToInsertParams(model)
	params.PublisherIds = value.GetPublisherIdsUUID()
	commit := func() error { return nil }
	rollback := func() {}
	if !tenancy.OrStandalone(ctx).IsStandalone() {
		var err error
		ctx, commit, rollback, err = s.db.Conn().BeginWork(ctx)
		if err != nil {
			return uuid.Nil, err
		}
	}
	defer rollback()
	id, err := s.db.InsertEndEntity(ctx, params)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return uuid.Nil, endentity.ErrEndEntityAlreadyExists.Wrap(ctx, err)
		}
		return uuid.Nil, oopsie.In(endentity.ServiceName).Wrap(ctx, err)
	}
	value.Id = id.String()
	if value.GetPassword() != "" {
		if err := s.publisherService.PublishTo(ctx, value.GetPublisherIdsUUID(), publisherPB.PublisherTriggerEvent_PUBLISHER_TRIGGER_EVENT_END_ENTITY_CREDENTIALS_ISSUED, &publisherPB.EndEntityCredentialsIssuedPayload{EndEntity: value, Password: value.GetPassword()}); err != nil {
			return uuid.Nil, err
		}
	}
	if err := commit(); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func (s *Store) GetEndEntity(ctx context.Context, id uuid.UUID) (*eePB.EndEntity, error) {
	row, err := s.db.SelectEndEntity(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "selecting end entity %s", id)
		}
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting end entity %s", id)
	}
	if err := endentity.DecryptPassword(ctx, s.envCryptoSvc, &row.EndEntity); err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decrypting password for end entity %s", id)
	}
	result, err := endentity.ModelToProto(&row.EndEntity, row.PublisherIds)
	if err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "converting end entity %s to proto", id)
	}
	return result, nil
}

func (s *Store) GetEndEntityForUpdate(ctx context.Context, id uuid.UUID) (*eePB.EndEntity, error) {
	row, err := s.db.SelectEndEntityForUpdate(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "selecting end entity %s for update", id)
		}
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting end entity %s for update", id)
	}
	if err := endentity.DecryptPassword(ctx, s.envCryptoSvc, &row.EndEntity); err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decrypting password for end entity %s", id)
	}
	result, err := endentity.ModelToProto(&row.EndEntity, row.PublisherIds)
	if err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "converting end entity %s to proto", id)
	}
	return result, nil
}

func (s *Store) GetEndEntityByLoginID(ctx context.Context, loginID string) (*eePB.EndEntity, error) {
	row, err := s.db.SelectEndEntityByLoginId(ctx, loginID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "selecting end entity with login ID %q", loginID)
		}
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting end entity with login ID %q", loginID)
	}
	if err := endentity.DecryptPassword(ctx, s.envCryptoSvc, &row.EndEntity); err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decrypting password for end entity with login ID %q", loginID)
	}
	result, err := endentity.ModelToProto(&row.EndEntity, row.PublisherIds)
	if err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "converting end entity with login ID %q to proto", loginID)
	}
	return result, nil
}

func (s *Store) GetEndEntityList(ctx context.Context, query *queryPB.PaginationRequest) ([]*eePB.EndEntity, *queryPB.PaginationResponse, error) {
	joinConfig := &paginate.ExtendedJoinConfig{
		AdditionalColumns: []string{
			"COALESCE((SELECT ARRAY_AGG(publisher_id ORDER BY publisher_id) FROM end_entity_publishers WHERE end_entity_id = end_entities.id), '{}')::uuid[] AS publisher_ids",
		},
	}
	data, meta, err := paginate.ProtoPaginateExtended(
		ctx,
		s.db.Conn(),
		nil,
		"end_entities",
		query,
		func(model *sqlDB.EndEntity, additionalData map[string]any) (*eePB.EndEntity, error) {
			if err := endentity.DecryptPassword(ctx, s.envCryptoSvc, model); err != nil {
				return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "decrypting password for end entity %s", model.ID)
			}
			result, err := endentity.ModelToProtoWithAdditionalData(model, additionalData)
			if err != nil {
				return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "converting end entity %s to proto", model.ID)
			}
			return result, nil
		},
		joinConfig,
	)
	if err != nil {
		return nil, nil, oopsie.In(endentity.ServiceName).Wrap(ctx, err)
	}
	return data, meta, nil
}

func (s *Store) UpdateEndEntity(ctx context.Context, value *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) error {
	// KEY_RECOVERY transitions must go through the mark/unmark service RPCs so
	// the configured key-recovery approval profile is honored. Internal callers
	// use UpdateEndEntityStatus.
	if updateMask == nil || slices.Contains(updateMask.Paths, "status") {
		if value.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY {
			return endentity.ErrEndEntityInvalidData.New(ctx, "key recovery status changes require the mark/unmark key recovery RPCs")
		}
		current, err := s.db.SelectEndEntity(ctx, value.GetIdUUID())
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting end entity %s", value.GetIdUUID())
		}
		if err == nil && eePB.EndEntityStatus(current.EndEntity.Status) == eePB.EndEntityStatus_END_ENTITY_STATUS_KEY_RECOVERY {
			return endentity.ErrEndEntityInvalidData.New(ctx, "key recovery status changes require the mark/unmark key recovery RPCs")
		}
	}
	return s.updateEndEntity(ctx, value, updateMask)
}

func (s *Store) UpdateEndEntityStatus(ctx context.Context, id uuid.UUID, status eePB.EndEntityStatus) error {
	return s.updateEndEntity(ctx, &eePB.EndEntity{
		Id:     id.String(),
		Status: status,
	}, &fieldmaskpb.FieldMask{Paths: []string{"status"}})
}

func (s *Store) updateEndEntity(ctx context.Context, value *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) error {
	passwordUpdated := updateMask == nil || slices.Contains(updateMask.Paths, "password")
	var profileDerivedPaths []string
	var err error
	if updateMask == nil {
		value, err = applyProfiles(ctx, value, s.eeProfStore, s.certProfStore)
	} else {
		value, profileDerivedPaths, err = s.applyProfilesForMaskedUpdate(ctx, value, updateMask)
	}
	if err != nil {
		return err
	}

	model, err := endentity.ProtoToModel(ctx, value, passwordUpdated)
	if err != nil {
		return endentity.ErrEndEntityInvalidData.Wrap(ctx, err)
	}
	if err := endentity.EncryptPassword(ctx, s.envCryptoSvc, model); err != nil {
		return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "encrypting password for end entity %s", value.GetIdUUID())
	}
	params := sqlDB.EndEntityToUpdateParams(model, updateMask)
	params.PublisherIds = value.GetPublisherIdsUUID()
	params.FieldMask, err = utils.BuildConditionalFieldMask(updateMask, params.FieldMask, []string{"publisher_ids"})
	if err != nil {
		return endentity.ErrEndEntityInvalidData.Wrap(ctx, err)
	}
	for _, path := range profileDerivedPaths {
		params.FieldMask, err = appendFieldMaskPath(params.FieldMask, path)
		if err != nil {
			return endentity.ErrEndEntityInvalidData.Wrap(ctx, err)
		}
	}

	if _, err := s.db.UpdateEndEntity(ctx, params); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// The update could have been skipped either because the entity does not
			// exist or because the expected updated_at no longer matches. Check
			// which one it is so callers can distinguish a missing entity from a
			// concurrent update.
			if _, selectErr := s.db.SelectEndEntity(ctx, value.GetIdUUID()); selectErr == nil {
				return endentity.ErrEndEntityConcurrentUpdate.Wrapf(ctx, err, "end entity %s was modified since it was read", value.GetIdUUID())
			}
			return endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "updating end entity %s", value.GetIdUUID())
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
			return endentity.ErrEndEntityAlreadyExists.Wrap(ctx, err)
		}
		return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "updating end entity %s", value.GetIdUUID())
	}
	return nil
}

func (s *Store) allowedRequests(ctx context.Context, profileID uuid.UUID) (int64, error) {
	profile, err := s.eeProfStore.GetEndEntityProfile(ctx, profileID)
	if err != nil {
		return 0, err
	}
	return profile.AllowedRequests, nil
}

func (s *Store) applyProfilesForMaskedUpdate(ctx context.Context, value *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) (*eePB.EndEntity, []string, error) {
	profileNeeded := slices.Contains(updateMask.Paths, "end_entity_profile_id") ||
		slices.Contains(updateMask.Paths, "password") ||
		slices.Contains(updateMask.Paths, "key_recoverable") ||
		(slices.Contains(updateMask.Paths, "status") && value.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_NEW)
	var profileID uuid.UUID
	if profileNeeded {
		var err error
		profileID, err = s.resolveProfileIDForUpdate(ctx, value, updateMask)
		if err != nil {
			return nil, nil, err
		}
	}

	if slices.Contains(updateMask.Paths, "end_entity_profile_id") {
		// Fetching the profile enforces read permission on the profile object
		// being switched to.
		if _, err := s.eeProfStore.GetEndEntityProfile(ctx, profileID); err != nil {
			return nil, nil, err
		}
	}

	derivedPaths := make([]string, 0, 2)
	if slices.Contains(updateMask.Paths, "password") {
		value.PasswordClear = ""
		profile, err := s.eeProfStore.GetEndEntityProfile(ctx, profileID)
		if err != nil {
			return nil, nil, err
		}
		if profile.StoreCleartextPassword {
			value.PasswordClear = value.Password
		}
		derivedPaths = append(derivedPaths, "password_clear")
	}
	if slices.Contains(updateMask.Paths, "status") && value.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_NEW {
		remainingRequests, err := s.allowedRequests(ctx, profileID)
		if err != nil {
			return nil, nil, err
		}
		value.RemainingRequests = remainingRequests
		derivedPaths = append(derivedPaths, "remaining_requests")
	}
	if slices.Contains(updateMask.Paths, "key_recoverable") {
		profile, err := s.eeProfStore.GetEndEntityProfile(ctx, profileID)
		if err != nil {
			return nil, nil, err
		}
		if profile.KeyRecoverableRequired {
			value.KeyRecoverable = true
		} else if !profile.UseKeyRecoverable {
			value.KeyRecoverable = false
		}
	}
	return value, derivedPaths, nil
}

func (s *Store) resolveProfileIDForUpdate(ctx context.Context, value *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) (uuid.UUID, error) {
	if slices.Contains(updateMask.Paths, "end_entity_profile_id") {
		if profileID := value.GetEndEntityProfileIdUUID(); profileID == uuid.Nil {
			return uuid.Nil, endentity.ErrEndEntityInvalidData.New(ctx, "end entity profile is required")
		}
		return value.GetEndEntityProfileIdUUID(), nil
	}
	current, err := s.db.SelectEndEntity(ctx, value.GetIdUUID())
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return uuid.Nil, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "selecting end entity %s", value.GetIdUUID())
		}
		return uuid.Nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "selecting end entity %s", value.GetIdUUID())
	}
	return current.EndEntity.EndEntityProfileID, nil
}

func appendFieldMaskPath(existingJSON []byte, path string) ([]byte, error) {
	if len(existingJSON) == 0 {
		return json.Marshal([]string{path})
	}
	var paths []string
	if err := json.Unmarshal(existingJSON, &paths); err != nil {
		return nil, err
	}
	if !slices.Contains(paths, path) {
		paths = append(paths, path)
	}
	return json.Marshal(paths)
}

func (s *Store) DeleteEndEntity(ctx context.Context, id uuid.UUID) error {
	if err := s.db.DeleteEndEntity(ctx, id); err != nil {
		return oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "deleting end entity %s", id)
	}
	return nil
}

func (s *Store) ConsumeEndEntityEnrollmentRequest(ctx context.Context, id uuid.UUID, expectedUpdatedAt *time.Time) (eePB.EndEntityStatus, int64, error) {
	var expected pgtype.Timestamptz
	if expectedUpdatedAt != nil {
		expected = pgtype.Timestamptz{Time: *expectedUpdatedAt, Valid: true}
	}
	row, err := s.db.ConsumeEndEntityEnrollmentRequest(ctx, sqlDB.ConsumeEndEntityEnrollmentRequestParams{
		StatusWhenZero:    int32(eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED),
		StatusWhenGtZero:  int32(eePB.EndEntityStatus_END_ENTITY_STATUS_NEW),
		ID:                id,
		ExpectedUpdatedAt: expected,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if _, selectErr := s.db.SelectEndEntity(ctx, id); selectErr == nil {
				return eePB.EndEntityStatus_END_ENTITY_STATUS_UNSPECIFIED, 0, endentity.ErrEndEntityConcurrentUpdate.Wrapf(ctx, err, "end entity %s was modified during enrollment", id)
			}
			return eePB.EndEntityStatus_END_ENTITY_STATUS_UNSPECIFIED, 0, endentity.ErrEndEntityNotFound.Wrapf(ctx, err, "consuming enrollment request for end entity %s", id)
		}
		return eePB.EndEntityStatus_END_ENTITY_STATUS_UNSPECIFIED, 0, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "consuming enrollment request for end entity %s", id)
	}
	return eePB.EndEntityStatus(row.Status), row.RemainingRequests, nil
}

// expireBatchSize bounds how many end entities a single expiration scan
// transitions in one transaction. larger backlogs drain over successive runs
// of the recurring task.
const expireBatchSize = 10000

func (s *Store) ExpireEndEntityPasswords(ctx context.Context) ([]uuid.UUID, error) {
	expired, err := s.db.ExpireEndEntityPasswords(ctx, sqlDB.ExpireEndEntityPasswordsParams{
		NewStatus:       int32(eePB.EndEntityStatus_END_ENTITY_STATUS_NEW),
		GeneratedStatus: int32(eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED),
		BatchSize:       expireBatchSize,
	})
	if err != nil {
		return nil, oopsie.In(endentity.ServiceName).Wrapf(ctx, err, "expiring end entity passwords")
	}
	return expired, nil
}

func applyProfiles(ctx context.Context, value *eePB.EndEntity, eeProfStore endentityprofile.Store, certProfStore certificateprofile.Store) (*eePB.EndEntity, error) {
	if value.GetEndEntityProfileIdUUID() == uuid.Nil {
		return nil, endentity.ErrEndEntityInvalidData.New(ctx, "end entity profile is required")
	}
	profile, err := eeProfStore.GetEndEntityProfile(ctx, value.GetEndEntityProfileIdUUID())
	if err != nil {
		return nil, err
	}
	if value.GetCertificateProfileIdUUID() == uuid.Nil {
		value.CertificateProfileId = profile.GetDefaultCertificateProfileId()
	}
	if value.GetCertificateAuthorityIdUUID() == uuid.Nil {
		value.CertificateAuthorityId = profile.GetDefaultCertificateAuthorityId()
	}
	if value.GetCertificateProfileIdUUID() == uuid.Nil {
		return nil, endentity.ErrEndEntityInvalidData.New(ctx, "certificate profile is required")
	}
	certificateProfile, err := certProfStore.GetCertificateProfile(ctx, value.GetCertificateProfileIdUUID())
	if err != nil {
		return nil, err
	}
	return apply.Profiles(ctx, value, profile, certificateProfile)
}
