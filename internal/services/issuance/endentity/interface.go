package endentity

import (
	"context"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// Store is the admin interface for managing end entities. Typical EE creation should occur via enrollment service
type Store interface {
	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_CREATE
	ImportEndEntities(ctx context.Context, page []*eePB.EndEntity, dryRun bool) (int64, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportEndEntities(ctx context.Context, query *queryPB.PaginationRequest) ([]*eePB.EndEntity, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_CREATE
	CreateEndEntity(ctx context.Context, endEntity *eePB.EndEntity) (uuid.UUID, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetEndEntity(ctx context.Context, id uuid.UUID) (*eePB.EndEntity, error)

	// GetEndEntityForUpdate selects the end entity and locks its row. It must
	// be called within a transaction for the lock to be meaningful.
	// @cache:skip
	GetEndEntityForUpdate(ctx context.Context, id uuid.UUID) (*eePB.EndEntity, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_READ
	// @cache:get key=loginID
	GetEndEntityByLoginID(ctx context.Context, loginID string) (*eePB.EndEntity, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_READ,list_id=id
	// @cache:skip
	GetEndEntityList(ctx context.Context, query *queryPB.PaginationRequest) ([]*eePB.EndEntity, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_UPDATE,object_id=endEntity.GetIdUUID()
	UpdateEndEntity(ctx context.Context, endEntity *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) error

	// UpdateEndEntityStatus sets an end entity's status directly. Internal use
	// only: it bypasses the key-recovery transition guard on UpdateEndEntity,
	// so callers must have already enforced the appropriate approval flow.
	UpdateEndEntityStatus(ctx context.Context, id uuid.UUID, status eePB.EndEntityStatus) error

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_DELETE,object_id=id
	DeleteEndEntity(ctx context.Context, id uuid.UUID) error

	// ConsumeEndEntityEnrollmentRequest atomically decrements the remaining
	// request counter for an end entity and returns the resulting status and
	// remaining count. expectedUpdatedAt provides an optimistic concurrency
	// guard; if the row's updated_at does not match, the request fails.
	ConsumeEndEntityEnrollmentRequest(ctx context.Context, id uuid.UUID, expectedUpdatedAt *time.Time) (eePB.EndEntityStatus, int64, error)

	// ExpireEndEntityPasswords moves NEW end entities to GENERATED when their
	// end entity profile configures password_expiration and they have not
	// enrolled within that window since they were last edited. Returns the IDs
	// of the expired end entities.
	ExpireEndEntityPasswords(ctx context.Context) ([]uuid.UUID, error)

	// SaveEndEntityKeyRecoveryData archives PKCS#8 private key material for
	// key recovery, encrypted with the environment token. Internal use only;
	// callers (enrollment issuance) must not expose the returned material.
	SaveEndEntityKeyRecoveryData(ctx context.Context, data *eePB.EndEntityKeyRecoveryData) (uuid.UUID, error)

	// GetEndEntityKeyRecoveryData returns archived key material, decrypted,
	// for a recovery claim or export. Internal use only, callers must enforce
	// authorization and the end entity's recovery state.
	// @cache:get key=id
	GetEndEntityKeyRecoveryData(ctx context.Context, id uuid.UUID) (*eePB.EndEntityKeyRecoveryData, error)

	// GetLatestEndEntityKeyRecoveryData returns the most recently archived
	// key material for an end entity, decrypted. Internal use only.
	// @cache:get key=endEntityID
	GetLatestEndEntityKeyRecoveryData(ctx context.Context, endEntityID uuid.UUID) (*eePB.EndEntityKeyRecoveryData, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_READ,object_id=endEntityID
	// GetEndEntityKeyRecoveryDataList lists archived key metadata for an end
	// entity, newest first. Key material is stripped.
	// @cache:get key=endEntityID
	GetEndEntityKeyRecoveryDataList(ctx context.Context, endEntityID uuid.UUID) ([]*eePB.EndEntityKeyRecoveryData, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_DELETE,object_id=endEntityID
	DeleteEndEntityKeyRecoveryData(ctx context.Context, endEntityID uuid.UUID, id uuid.UUID) error

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_READ,list_id=end_entity_id
	// ExportEndEntityKeyRecoveryData exports archived keys with decrypted
	// PKCS#8 key material, matching how cleartext passwords are exported.
	// @cache:skip
	ExportEndEntityKeyRecoveryData(ctx context.Context, query *queryPB.PaginationRequest) ([]*eePB.EndEntityKeyRecoveryData, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_CREATE
	// ImportEndEntityKeyRecoveryData imports archived keys, re-encrypting the
	// PKCS#8 key material with the environment token.
	ImportEndEntityKeyRecoveryData(ctx context.Context, page []*eePB.EndEntityKeyRecoveryData, dryRun bool) (int64, error)
}

type Service interface {
	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_REVOKE,object_id=endEntityID
	// RevokeEndEntity returns the work item ID if the revocation was queued
	// for approval, or an invalid uuid.NullUUID if it was applied immediately.
	RevokeEndEntity(ctx context.Context, endEntityID uuid.UUID, revocationReason string) (uuid.NullUUID, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_UPDATE,object_id=endEntityID
	// MarkEndEntityForKeyRecovery marks an end entity for key recovery so its
	// archived keys can be claimed through enrollment. Returns the work item
	// ID if marking was queued for approval, or an invalid uuid.NullUUID if
	// it was applied immediately.
	MarkEndEntityForKeyRecovery(ctx context.Context, endEntityID uuid.UUID) (uuid.NullUUID, error)

	// @auth:resource=RESOURCE_END_ENTITY,action=ACTION_UPDATE,object_id=endEntityID
	// UnmarkEndEntityForKeyRecovery returns a key-recovery-marked end entity
	// to NEW so it can enroll again. Returns the work item ID if queued for
	// approval.
	UnmarkEndEntityForKeyRecovery(ctx context.Context, endEntityID uuid.UUID) (uuid.NullUUID, error)
}
