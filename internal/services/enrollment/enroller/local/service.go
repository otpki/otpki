package local

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/otpki/iogo/crypto/x509"

	"connectrpc.com/connect/v2"
	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/oids"
	"github.com/otpki/otpki-pkg/oopsie"
	"github.com/otpki/otpki-pkg/password"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	certificateProfilePB "github.com/otpki/otpki/gen/otpki/common/core/certificate_profile/v1"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	eeProfilePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity_profile/v1"
	enrollPB "github.com/otpki/otpki/gen/otpki/common/core/enroller/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/enrollment/enroller"
	"github.com/otpki/otpki/internal/services/enrollment/enrollmentrequest"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/certificateprofile"
	"github.com/otpki/otpki/internal/services/issuance/endentity"
	eeapply "github.com/otpki/otpki/internal/services/issuance/endentity/apply"
	"github.com/otpki/otpki/internal/services/issuance/endentityprofile"
	sdk "github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509Provider "github.com/otpki/otpki/plugins/certificateauthority/x509"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const approvalPayloadKind = "otpki.enrollment.v1"

type Service struct {
	es        endentity.Store
	cp        certificateprofile.Store
	eep       endentityprofile.Store
	cas       certificateauthority.Store
	ca        certificateauthority.Service
	wi        workitem.Store
	cs        certificate.Store
	ers       enrollmentrequest.Store
	db        database.Querier
	providers map[sdk.ID]sdk.Provider
}

type enrollmentTarget struct {
	endEntity     *eePB.EndEntity
	persisted     bool
	inline        bool
	requestID     uuid.UUID
	requestRecord *enrollPB.EnrollmentRequestRecord
	workItemID    uuid.UUID
}

type enrollmentConfiguration struct {
	certificateProfile   *certificateProfilePB.CertificateProfile
	endEntityProfile     *eeProfilePB.EndEntityProfile
	certificateAuthority *caPB.CertificateAuthority
}

type approvalPayload struct {
	Kind       string `json:"kind"`
	Enrollment []byte `json:"enrollment"`
	EndEntity  []byte `json:"end_entity,omitempty"`
	LoginID    string `json:"login_id,omitempty"`
	Protocol   int32  `json:"protocol"`
}

func NewService(
	es endentity.Store,
	cp certificateprofile.Store,
	eep endentityprofile.Store,
	cas certificateauthority.Store,
	ca certificateauthority.Service,
	wi workitem.Store,
	cs certificate.Store,
	ers enrollmentrequest.Store,
	db database.Querier,
	providers map[sdk.ID]sdk.Provider,
) *Service {
	return &Service{es: es, cp: cp, eep: eep, cas: cas, ca: ca, wi: wi, cs: cs, ers: ers, db: db, providers: providers}
}

func (s *Service) Enroll(ctx context.Context, request *enroller.EnrollRequest) (*enrollPB.EnrollmentResponse, error) {
	return s.enroll(ctx, request, false)
}

func (s *Service) GetEnrollmentStatus(ctx context.Context, request *enroller.GetEnrollmentStatusRequest) (*enrollPB.EnrollmentResponse, error) {
	if request == nil {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "request is required")
	}
	// Status reads touch end entity, work item, and certificate records that
	// the caller only needs ENROLL permission for.
	ctx = enroller.WithEnrollmentPermissions(ctx)
	if err := s.checkBoundArtifact(ctx, request.RequestID, request.ExpectedArtifactDigest); err != nil {
		return nil, err
	}
	if request.RequestID != "" {
		// The request ID is an unguessable credential issued only to the
		// requester at deferral time, so it authorizes the lookup on its own.
		return s.getEnrollmentStatusByRequestID(ctx, request.RequestID)
	}
	var ee *eePB.EndEntity
	var err error
	switch {
	case request.EndEntityID != "":
		id, parseErr := uuid.Parse(request.EndEntityID)
		if parseErr != nil {
			return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, parseErr)
		}
		ee, err = s.es.GetEndEntity(ctx, id)
	case request.LoginID != "":
		ee, err = s.es.GetEndEntityByLoginID(ctx, request.LoginID)
	default:
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end_entity_id, login_id, or request_id is required")
	}
	if err != nil {
		return nil, err
	}
	// Identifier-based lookups expose end entity data, so the EE password is
	// required whenever the end entity has one set.
	if err := verifyPassword(ctx, ee, request.Password); err != nil {
		return nil, err
	}
	return s.enrollmentResponseForEndEntity(ctx, ee)
}

func (s *Service) getEnrollmentStatusByRequestID(ctx context.Context, requestID string) (*enrollPB.EnrollmentResponse, error) {
	id, err := uuid.Parse(requestID)
	if err != nil {
		return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}
	record, err := s.ers.GetEnrollmentRequest(ctx, id)
	if err != nil {
		if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
			return s.enrollmentStatusForWorkItem(ctx, id)
		}
		return nil, err
	}
	return s.enrollmentResponseForRecord(ctx, record)
}

// enrollmentResponseForRecord builds the status response for a persisted
// enrollment request record.
func (s *Service) enrollmentResponseForRecord(ctx context.Context, record *enrollPB.EnrollmentRequestRecord) (*enrollPB.EnrollmentResponse, error) {
	ee, err := s.es.GetEndEntity(ctx, record.GetEndEntityIdUUID())
	if err != nil {
		return nil, err
	}
	resp := &enrollPB.EnrollmentResponse{
		EndEntity: ee,
		RequestId: new(record.GetId()),
	}
	if record.Status == enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_ISSUED {
		cert, err := s.getCertificateForRequest(ctx, record)
		if err != nil {
			return nil, err
		}
		resp.Certificate = cert
	}
	return resp, nil
}

// enrollmentStatusForWorkItem resolves a request_id that identifies an
// approval work item rather than a persisted enrollment request record, the
// case for enrollments deferred pending add/edit approval.
func (s *Service) enrollmentStatusForWorkItem(ctx context.Context, id uuid.UUID) (*enrollPB.EnrollmentResponse, error) {
	item, err := s.wi.GetWorkItem(ctx, id)
	if err != nil {
		return nil, err
	}
	if item.GetResourceType() != authPB.Resource_RESOURCE_END_ENTITY {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "request_id does not identify an enrollment")
	}
	switch item.GetStatus() {
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING:
		ee := &eePB.EndEntity{
			Id:     item.GetResourceId(),
			Status: eePB.EndEntityStatus_END_ENTITY_STATUS_WAITING_FOR_APPROVAL,
		}
		// Surface the pending end entity's identity so status checks show more
		// than a bare status.
		if pending, handled, err := pendingApprovalRequest(ctx, item); err == nil && handled && pending.EndEntity != nil {
			ee = proto.CloneOf(pending.EndEntity)
			ee.Status = eePB.EndEntityStatus_END_ENTITY_STATUS_WAITING_FOR_APPROVAL
			// The pending payload carries the submitted plaintext password; never
			// echo it back; password_clear is the read-side field.
			ee.Password = ""
		}
		return &enrollPB.EnrollmentResponse{
			RequestId: new(item.GetId()),
			EndEntity: ee,
		}, nil
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_REJECTED:
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "enrollment request was rejected")
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_FAILED:
		// The approval passed but applying the enrollment failed (e.g. a
		// colliding login ID). An approver can amend the work item or retry it.
		reason := item.GetStatusReason()
		if reason == "" {
			reason = "unknown error"
		}
		return nil, enroller.ErrEnrollmentInvalidState.Errorf(ctx,
			"enrollment failed after approval: %s. An approver can edit or retry the request.", reason)
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_APPROVED:
		// Approval runs the enrollment. the end entity exists afterwards. The
		// request record linked to this work item is the authoritative handle
		// for the approved CSR.
		record, err := s.ers.GetEnrollmentRequestByWorkItemID(ctx, id)
		if err == nil {
			return s.enrollmentResponseForRecord(ctx, record)
		}
		if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return nil, err
		}
		// The approval apply step persists the linked record after the work
		// item commits APPROVED, so a concurrent reader can observe the status
		// before the record lands. Surface the lookup's NotFound so callers
		// keep polling instead of failing on a record that is about to exist.
		// Payloads without a signing request (an end-entity add, or server-side
		// key generation issued at approval) legitimately have no record;
		// report the end entity itself.
		if pending, handled, perr := pendingApprovalRequest(ctx, item); perr != nil {
			return nil, perr
		} else if handled && pending.Enrollment.GetRequest() != nil {
			return nil, err
		}
		ee, err := s.es.GetEndEntity(ctx, item.GetResourceIdUUID())
		if err != nil {
			return nil, err
		}
		resp, err := s.enrollmentResponseForEndEntity(ctx, ee)
		if err != nil {
			return nil, err
		}
		// This request tracks the work item alone; request handles of other
		// enrollments pending on the end entity do not belong to it.
		resp.RequestId = new(item.GetId())
		resp.PendingRequestIds = nil
		return resp, nil
	default:
		return &enrollPB.EnrollmentResponse{RequestId: new(item.GetId())}, nil
	}
}

func (s *Service) enrollmentResponseForEndEntity(ctx context.Context, ee *eePB.EndEntity) (*enrollPB.EnrollmentResponse, error) {
	cert, err := latestActiveCertificate(ctx, s.cs, ee.GetIdUUID())
	if err != nil {
		return nil, err
	}
	resp := &enrollPB.EnrollmentResponse{Certificate: cert, EndEntity: ee}
	// Surface the enrollment request handles so identifier lookups can resume
	// a deferred issuance without knowing the request ID. An end entity may
	// have several pending requests, so all of them are listed; the newest
	// pending record is the primary handle, falling back to the newest record
	// for display.
	records, err := s.ers.GetEnrollmentRequestsByEndEntityID(ctx, ee.GetIdUUID())
	if err != nil {
		return nil, err
	}
	var latest *enrollPB.EnrollmentRequestRecord
	for _, record := range records {
		if record.GetStatus() == enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_PENDING {
			resp.PendingRequestIds = append(resp.PendingRequestIds, record.GetId())
			latest = record
		} else if latest == nil {
			latest = record
		}
	}
	// Records come back in created_at order; present pending IDs newest first.
	slices.Reverse(resp.PendingRequestIds)
	if latest != nil {
		resp.RequestId = new(latest.GetId())
	}
	return resp, nil
}

func (s *Service) enroll(ctx context.Context, request *enroller.EnrollRequest, approved bool) (*enrollPB.EnrollmentResponse, error) {
	// Enrollment internally performs profile/CA reads, end entity writes, and
	// certificate issuance on the caller's behalf. Merge the internal grant
	// into the principal so those checks pass while the caller's identity is
	// preserved for auditing.
	ctx = enroller.WithEnrollmentPermissions(ctx)

	if err := validateRequest(ctx, request); err != nil {
		return nil, err
	}

	if request.ExpectedArtifactDigest != nil && (request.Enrollment.GetServerKeyGeneration() != nil || request.Enrollment.GetKeyRecovery() != nil) {
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "request artifact mode no longer matches original enrollment")
	}
	if err := s.checkBoundArtifact(ctx, request.RequestID, request.ExpectedArtifactDigest); err != nil {
		return nil, err
	}
	target, rawInline, err := s.resolveTarget(ctx, request)
	if err != nil {
		return nil, err
	}
	// An approval apply run carries its work item so a deferred request
	// record is linked at creation.
	if request.WorkItemID != uuid.Nil {
		target.workItemID = request.WorkItemID
	}

	var config *enrollmentConfiguration
	if target.inline {
		target.endEntity, config, err = s.applyInlineEndEntity(ctx, target.endEntity)
	} else {
		config, err = s.loadConfiguration(ctx, target.endEntity)
	}
	if err != nil {
		return nil, err
	}
	// An inline end entity is a create; it must not collide with an existing
	// one. Check before approval queuing so the failure surfaces at submit
	// time instead of inside the work item.
	if target.inline && !config.certificateAuthority.GetEphemeralEndEntity() {
		if err := s.ensureEndEntityAbsent(ctx, target.endEntity); err != nil {
			return nil, err
		}
	}
	// A request_id claim is authorized by possession of the deferred request
	// handle, so the EE password (which may be auto-generated and unknown to
	// the requester) is not required.
	if request.ValidatePassword && target.persisted && !approved && request.RequestID == "" {
		if err := verifyPassword(ctx, target.endEntity, request.Password); err != nil {
			return nil, err
		}
	}
	// An end entity accompanying a persisted-target enrollment is an update
	// overlay: apply the masked fields before issuing so profile or identity
	// changes take effect for this certificate.
	if target.persisted && request.EndEntity != nil && len(request.EndEntityUpdateMask.GetPaths()) > 0 {
		overlay := proto.CloneOf(request.EndEntity)
		overlay.Id = target.endEntity.Id
		if err := s.validateOverlayConstraints(ctx, target.endEntity, overlay, request.EndEntityUpdateMask); err != nil {
			return nil, err
		}
		if err := s.es.UpdateEndEntity(ctx, overlay, request.EndEntityUpdateMask); err != nil {
			return nil, err
		}
		target.endEntity, err = s.es.GetEndEntity(ctx, target.endEntity.GetIdUUID())
		if err != nil {
			return nil, err
		}
		config, err = s.loadConfiguration(ctx, target.endEntity)
		if err != nil {
			return nil, err
		}
	}
	// A key recovery claim returns archived key material instead of issuing.
	// The EE password was verified above; the EE must be marked for recovery.
	if request.Enrollment.GetKeyRecovery() != nil {
		if target.inline {
			return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "key recovery requires an existing end entity")
		}
		return s.claimKeyRecovery(ctx, request, target)
	}
	// The generated-to-new transition belongs in the locked issuance transaction.
	// Validate its resulting state there so another issuance cannot make this
	// preflight check stale while we wait for the end-entity row.
	if !target.persisted || !request.AutoResetGeneratedEndEntity || target.endEntity.Status != eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED {
		if err := validateEndEntity(ctx, s.cs, target.endEntity, config.endEntityProfile); err != nil {
			return nil, err
		}
	}
	approvalProfileID := approvalProfile(config)
	if approvalProfileID.Valid && target.inline && !approved {
		return s.queueApproval(ctx, request, target, rawInline, approvalProfileID.UUID)
	}

	if target.inline {
		created := proto.CloneOf(target.endEntity)
		if !config.certificateAuthority.GetEphemeralEndEntity() {
			id, err := s.es.CreateEndEntity(ctx, created)
			if err != nil {
				return nil, err
			}
			target.endEntity, err = s.es.GetEndEntity(ctx, id)
			if err != nil {
				return nil, err
			}
			target.persisted = true
			config, err = s.loadConfiguration(ctx, target.endEntity)
			if err != nil {
				return nil, err
			}
			if err := validateEndEntity(ctx, s.cs, target.endEntity, config.endEntityProfile); err != nil {
				return nil, err
			}
		} else {
			target.endEntity = created
		}
		// If no CSR was supplied and the server is not generating the key pair,
		// the Add/Edit is complete on its own. The EE can come back later with
		// the CSR (and the new end_entity_id or login) to pick up the
		// certificate. Server-side key generation synthesizes its own request
		// artifact, so issuance must proceed.
		if request.Enrollment.Request == nil && request.Enrollment.GetServerKeyGeneration() == nil {
			return &enrollPB.EnrollmentResponse{EndEntity: target.endEntity}, nil
		}
		// An inline end entity with a CSR and no approval can be issued
		// immediately after creation.
	}

	return s.issueCertificateForEndEntity(ctx, request, target, config)
}

// allowedEndEntityOverlayUpdateMaskPaths lists the end entity fields an
// enrollee may update on a persisted end entity through the enrollment
// field mask
var allowedEndEntityOverlayUpdateMaskPaths = []string{
	"display_name",
	"email",
	"description",
	"password",
	"end_entity_profile_id",
	"certificate_profile_id",
	"certificate_authority_id",
	"publisher_ids",
	"validity_start_time_offset",
	"validity_start_date",
	"validity_end_time_offset",
	"validity_end_date",
	"provider_config",
}

func validateOverlayUpdateMaskPaths(ctx context.Context, updateMask *fieldmaskpb.FieldMask) error {
	var rejected []string
	for _, path := range updateMask.GetPaths() {
		if !slices.Contains(allowedEndEntityOverlayUpdateMaskPaths, path) {
			rejected = append(rejected, path)
		}
	}
	if len(rejected) == 0 {
		return nil
	}
	return enroller.ErrEnrollmentInvalidData.Errorf(ctx, "end entity fields cannot be updated during enrollment: %s", strings.Join(rejected, ", "))
}

// validateOverlayConstraints enforces the end entity profile's policy on an
// enrollment overlay before it is written
func (s *Service) validateOverlayConstraints(ctx context.Context, current, overlay *eePB.EndEntity, updateMask *fieldmaskpb.FieldMask) error {
	paths := updateMask.GetPaths()
	startInMask := slices.Contains(paths, "validity_start_time_offset") || slices.Contains(paths, "validity_start_date")
	endInMask := slices.Contains(paths, "validity_end_time_offset") || slices.Contains(paths, "validity_end_date")
	profileInMask := slices.Contains(paths, "end_entity_profile_id")
	needsProfile := profileInMask || startInMask || endInMask ||
		slices.Contains(paths, "certificate_profile_id") ||
		slices.Contains(paths, "certificate_authority_id") ||
		slices.Contains(paths, "publisher_ids") ||
		slices.Contains(paths, "email")
	var profile *eeProfilePB.EndEntityProfile
	if needsProfile {
		// profile-governed fields are checked against the profile the entity
		// ends up with
		profileID := current.GetEndEntityProfileIdUUID()
		if profileInMask {
			profileID = overlay.GetEndEntityProfileIdUUID()
		}
		var err error
		profile, err = s.eep.GetEndEntityProfile(ctx, profileID)
		if err != nil {
			return err
		}
		// The entity keeps its provider family across a profile switch
		// (provider_id can't be updated through enrollment), so a profile for
		// a different provider would leave provider_config uninterpretable.
		if profileInMask && profile.GetProviderId() != "" && current.GetProviderId() != "" && profile.GetProviderId() != current.GetProviderId() {
			return enroller.ErrEnrollmentPolicyValidation.New(ctx, "end entity profile provider does not match the end entity provider")
		}
	}

	if slices.Contains(paths, "certificate_profile_id") {
		if available := profile.GetAvailableCertificateProfileIdsUUID(); len(available) > 0 && !slices.Contains(available, overlay.GetCertificateProfileIdUUID()) {
			return enroller.ErrEnrollmentPolicyValidation.New(ctx, "certificate profile is not allowed")
		}
	}
	if slices.Contains(paths, "certificate_authority_id") {
		if available := profile.GetAvailableCertificateAuthorityIdsUUID(); len(available) > 0 && !slices.Contains(available, overlay.GetCertificateAuthorityIdUUID()) {
			return enroller.ErrEnrollmentPolicyValidation.New(ctx, "certificate authority is not allowed")
		}
	}
	if slices.Contains(paths, "publisher_ids") {
		for _, publisherID := range overlay.GetPublisherIdsUUID() {
			if available := profile.GetAvailablePublisherIdsUUID(); len(available) > 0 && !slices.Contains(available, publisherID) {
				return enroller.ErrEnrollmentPolicyValidation.New(ctx, "publisher is not allowed")
			}
		}
	}
	if slices.Contains(paths, "email") {
		if !profile.UseEmail {
			return enroller.ErrEnrollmentPolicyValidation.New(ctx, "email is not enabled for the end entity profile")
		}
		if overlay.Email == "" && profile.EmailRequired {
			return enroller.ErrEnrollmentPolicyValidation.New(ctx, "email is required")
		}
		if overlay.Email != "" {
			_, domain, found := strings.Cut(overlay.Email, "@")
			if !found || domain == "" || strings.Contains(domain, "@") {
				return enroller.ErrEnrollmentPolicyValidation.New(ctx, "email is invalid")
			}
			if !profile.EmailDomainModifiable && domain != profile.EmailDomain {
				return enroller.ErrEnrollmentPolicyValidation.Errorf(ctx, "email domain must match configured domain %q", profile.EmailDomain)
			}
		}
	}
	if startInMask && (!profile.UseValidityStartTime || !profile.ValidityStartTimeModifiable) {
		return enroller.ErrEnrollmentPolicyValidation.New(ctx, "validity start time is not modifiable")
	}
	if endInMask && (!profile.UseValidityEndTime || !profile.ValidityEndTimeModifiable) {
		return enroller.ErrEnrollmentPolicyValidation.New(ctx, "validity end time is not modifiable")
	}
	if startInMask || endInMask {
		certProfileID := current.GetCertificateProfileIdUUID()
		if slices.Contains(paths, "certificate_profile_id") {
			certProfileID = overlay.GetCertificateProfileIdUUID()
		}
		if certProfileID != uuid.Nil {
			certProfile, err := s.cp.GetCertificateProfile(ctx, certProfileID)
			if err != nil {
				return err
			}
			if !certProfile.AllowValidityOverride {
				return enroller.ErrEnrollmentPolicyValidation.New(ctx, "validity override is not allowed by the certificate profile")
			}
		}
	}
	// provider_config is opaque to the end entity profile. its validation is
	// delegated to the provider the effective certificate authority selects —
	// the same hook issuance calls before signing.
	if slices.Contains(paths, "provider_config") || slices.Contains(paths, "certificate_authority_id") {
		if err := s.validateOverlayProvider(ctx, current, overlay, paths); err != nil {
			return err
		}
	}
	return nil
}

// validateOverlayProvider checks that an overlay keeps the entity on the
// provider family its certificate authority serves and delegates validation
// of a new provider_config to that provider, mirroring what issuance checks
// before signing.
func (s *Service) validateOverlayProvider(ctx context.Context, current, overlay *eePB.EndEntity, paths []string) error {
	caID := current.GetCertificateAuthorityIdUUID()
	if slices.Contains(paths, "certificate_authority_id") {
		caID = overlay.GetCertificateAuthorityIdUUID()
	}
	providerID := current.GetProviderId()
	if caID != uuid.Nil {
		ca, err := s.cas.GetCertificateAuthority(ctx, caID)
		if err != nil {
			return err
		}
		if current.GetProviderId() != ca.GetProviderId() {
			return enroller.ErrEnrollmentInvalidData.New(ctx, "end entity provider does not match the certificate authority provider")
		}
		providerID = ca.GetProviderId()
	}
	if !slices.Contains(paths, "provider_config") || providerID == "" {
		return nil
	}
	provider, ok := s.providers[sdk.ID(providerID)]
	if !ok {
		return enroller.ErrEnrollmentInvalidData.Errorf(ctx, "certificate authority provider %q is not available", providerID)
	}
	probe := proto.CloneOf(current)
	probe.ProviderId = providerID
	probe.ProviderConfig = overlay.GetProviderConfig()
	if err := provider.ValidateEndEntity(ctx, probe); err != nil {
		return enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}
	return nil
}

func validateRequest(ctx context.Context, request *enroller.EnrollRequest) error {
	if request == nil || request.Enrollment == nil {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "enrollment must be provided")
	}

	request.RequestID = firstNonEmpty(request.RequestID, request.Enrollment.GetRequestId())
	hasRequestID := request.RequestID != ""
	hasInline := request.EndEntity != nil
	hasLoginID := strings.TrimSpace(request.LoginID) != ""
	hasEndEntityID := request.Enrollment.EndEntityId != nil
	hasMask := len(request.EndEntityUpdateMask.GetPaths()) > 0

	if request.Enrollment.GetKeyRecovery() != nil && request.Enrollment.GetServerKeyGeneration() != nil {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "key_recovery cannot be combined with server_key_generation")
	}

	if hasRequestID {
		if hasInline || hasLoginID || hasEndEntityID || hasMask {
			return enroller.ErrEnrollmentInvalidData.New(ctx, "request_id cannot be combined with end_entity, login_id, enrollment.end_entity_id, or end_entity_update_mask")
		}
		return nil
	}

	if hasInline {
		switch boolCount(hasEndEntityID, hasLoginID) {
		case 0:
			if hasMask {
				return enroller.ErrEnrollmentInvalidData.New(ctx, "end_entity_update_mask requires enrollment.end_entity_id or login_id")
			}
			// An inline end entity may optionally include the CSR. When Add/Edit is
			// approval-gated the CSR is ignored and the EE must come back to pick it
			// up. When no approval is required, the CSR is issued immediately after
			// the EE is created.
			if request.Enrollment.Request != nil {
				return validateRequestArtifact(ctx, request.Enrollment.Request)
			}
			return nil
		case 1:
			// end_entity is an update overlay on the resolved end entity; the
			// mask makes the intent explicit so unspecified fields are never
			// clobbered.
			if !hasMask {
				return enroller.ErrEnrollmentInvalidData.New(ctx, "end_entity_update_mask is required when end_entity is combined with enrollment.end_entity_id or login_id")
			}
			if err := validateOverlayUpdateMaskPaths(ctx, request.EndEntityUpdateMask); err != nil {
				return err
			}
		default:
			return enroller.ErrEnrollmentInvalidData.New(ctx, "exactly one of enrollment.end_entity_id or login_id must be provided")
		}
	} else if hasMask {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "end_entity_update_mask requires end_entity")
	}

	if boolCount(hasEndEntityID, hasLoginID) != 1 {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "exactly one of end_entity, enrollment.end_entity_id, or login_id must be provided")
	}
	// server-side key generation and key recovery claims do not need a
	// request artifact
	if request.Enrollment.Request == nil && request.Enrollment.GetServerKeyGeneration() == nil && request.Enrollment.GetKeyRecovery() == nil {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "enrollment request artifact is required")
	}
	if request.Enrollment.Request == nil {
		return nil
	}
	return validateRequestArtifact(ctx, request.Enrollment.Request)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func validateRequestArtifact(ctx context.Context, artifact *caPB.CertificateAuthorityArtifact) error {
	if artifact == nil {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "enrollment request artifact must be provided")
	}
	if strings.TrimSpace(artifact.Format) == "" {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "enrollment request artifact format must be provided")
	}
	if len(artifact.Data) == 0 {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "enrollment request artifact data must be provided")
	}
	return nil
}

func (s *Service) resolveTarget(ctx context.Context, request *enroller.EnrollRequest) (*enrollmentTarget, *eePB.EndEntity, error) {
	hasRequestID := request.RequestID != ""
	hasEndEntityID := request.Enrollment.EndEntityId != nil
	loginID := strings.TrimSpace(request.LoginID)
	hasLoginID := loginID != ""
	hasInline := request.EndEntity != nil

	if hasRequestID {
		id, err := uuid.Parse(request.RequestID)
		if err != nil {
			return nil, nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
		}
		record, err := s.ers.GetEnrollmentRequest(ctx, id)
		if err != nil {
			if oopsie.ConnectCodeOf(err) == connect.CodeNotFound {
				return s.resolveWorkItemTarget(ctx, request, id)
			}
			return nil, nil, err
		}
		ee, err := s.es.GetEndEntity(ctx, record.GetEndEntityIdUUID())
		if err != nil {
			return nil, nil, err
		}
		return &enrollmentTarget{endEntity: ee, persisted: true, requestID: id, requestRecord: record}, nil, nil
	}

	// An end entity accompanying an identifier is an update overlay, not a
	// target selector; it is an inline create only when no identifier is set.
	// The identifier+overlay+mask combination is checked by validateRequest.
	hasIdentifier := hasEndEntityID || hasLoginID
	if boolCount(hasEndEntityID, hasLoginID, hasInline && !hasIdentifier) != 1 {
		return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "exactly one of enrollment.end_entity_id, login_id, or end_entity must be provided")
	}

	if hasEndEntityID {
		id := request.Enrollment.GetEndEntityIdUUID()
		if !id.Valid || id.UUID == uuid.Nil {
			return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "enrollment.end_entity_id must be a valid UUID")
		}
		ee, err := s.es.GetEndEntity(ctx, id.UUID)
		return &enrollmentTarget{endEntity: ee, persisted: true}, nil, err
	}
	if hasLoginID {
		ee, err := s.es.GetEndEntityByLoginID(ctx, loginID)
		return &enrollmentTarget{endEntity: ee, persisted: true}, nil, err
	}

	raw := proto.CloneOf(request.EndEntity)
	return &enrollmentTarget{endEntity: proto.CloneOf(raw), inline: true}, raw, nil
}

// resolveWorkItemTarget resolves a request_id that identifies a deferred
// approval work item instead of a persisted enrollment request record. The
// request artifact stored with the approval is merged back into the claim so
// the requester does not need to re-upload the CSR.
func (s *Service) resolveWorkItemTarget(ctx context.Context, request *enroller.EnrollRequest, id uuid.UUID) (*enrollmentTarget, *eePB.EndEntity, error) {
	item, err := s.wi.GetWorkItem(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if item.GetResourceType() != authPB.Resource_RESOURCE_END_ENTITY {
		return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "request_id does not identify an enrollment")
	}
	switch item.GetStatus() {
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING:
		return nil, nil, enroller.ErrEnrollmentInvalidState.New(ctx, "enrollment is waiting for approval")
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_REJECTED:
		return nil, nil, enroller.ErrEnrollmentInvalidState.New(ctx, "enrollment request was rejected")
	case authPB.WorkItemStatus_WORK_ITEM_STATUS_FAILED:
		reason := item.GetStatusReason()
		if reason == "" {
			reason = "unknown error"
		}
		return nil, nil, enroller.ErrEnrollmentInvalidState.Errorf(ctx,
			"enrollment failed after approval: %s. An approver can edit or retry the request.", reason)
	}
	ee, err := s.es.GetEndEntity(ctx, item.GetResourceIdUUID())
	if err != nil {
		return nil, nil, err
	}
	pending, handled, err := pendingApprovalRequest(ctx, item)
	if err != nil {
		return nil, nil, err
	}
	if handled {
		if request.Enrollment.GetRequest() == nil {
			request.Enrollment.Request = pending.Enrollment.GetRequest()
		}
		// Key generation and recovery options from the deferred request carry
		// over to the claim unless the claimant supplies their own.
		if request.Enrollment.GetServerKeyGeneration() == nil {
			request.Enrollment.ServerKeyGeneration = pending.Enrollment.GetServerKeyGeneration()
		}
		if request.Enrollment.GetKeyRecovery() == nil {
			request.Enrollment.KeyRecovery = pending.Enrollment.GetKeyRecovery()
		}
		if request.Protocol == certificatePB.IssuingProtocol_ISSUING_PROTOCOL_UNSPECIFIED {
			request.Protocol = pending.Protocol
		}
	}
	if request.Enrollment.GetRequest() == nil && request.Enrollment.GetServerKeyGeneration() == nil && request.Enrollment.GetKeyRecovery() == nil {
		return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "this request does not carry a certificate request; enroll again with a signing request")
	}
	// The request record linked to this work item carries the approved CSR.
	// Adopt it so a claim via the work item ID issues that request and marks
	// the record fulfilled.
	target := &enrollmentTarget{endEntity: ee, persisted: true, workItemID: id}
	record, err := s.ers.GetEnrollmentRequestByWorkItemID(ctx, id)
	if err != nil {
		if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return nil, nil, err
		}
		// Approval commits before its apply step writes the linked record, so
		// a claim can observe APPROVED before the record lands. Fall back to
		// the artifact merged from the work item payload; the issuance
		// transaction serializes with the apply on the approval advisory lock
		// and writes the fulfilled record itself.
		return target, nil, nil
	}
	target.requestRecord = record
	target.requestID = record.GetIdUUID()
	return target, nil, nil
}

func boolCount(values ...bool) int {
	count := 0
	for _, value := range values {
		if value {
			count++
		}
	}
	return count
}

func (s *Service) applyInlineEndEntity(ctx context.Context, ee *eePB.EndEntity) (*eePB.EndEntity, *enrollmentConfiguration, error) {
	eeProfileID := ee.GetEndEntityProfileIdUUID()
	if eeProfileID == uuid.Nil {
		return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end entity profile must be provided")
	}
	eeProfile, err := s.eep.GetEndEntityProfile(ctx, eeProfileID)
	if err != nil {
		return nil, nil, err
	}

	certificateProfileID := ee.GetCertificateProfileIdUUID()
	if certificateProfileID == uuid.Nil {
		certificateProfileID = eeProfile.GetDefaultCertificateProfileIdUUID().UUID
	}
	if certificateProfileID == uuid.Nil {
		return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end entity certificate profile must be provided")
	}
	certificateProfile, err := s.cp.GetCertificateProfile(ctx, certificateProfileID)
	if err != nil {
		return nil, nil, err
	}

	applied, err := eeapply.Profiles(ctx, ee, eeProfile, certificateProfile)
	if err != nil {
		return nil, nil, err
	}
	if applied.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_UNSPECIFIED {
		applied.Status = eePB.EndEntityStatus_END_ENTITY_STATUS_NEW
	}
	caID := applied.GetCertificateAuthorityIdUUID()
	if caID == uuid.Nil {
		return nil, nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end entity certificate authority must be provided")
	}
	ca, err := s.cas.GetCertificateAuthority(ctx, caID)
	if err != nil {
		return nil, nil, err
	}
	return applied, &enrollmentConfiguration{certificateProfile: certificateProfile, endEntityProfile: eeProfile, certificateAuthority: ca}, nil
}

func (s *Service) loadConfiguration(ctx context.Context, ee *eePB.EndEntity) (*enrollmentConfiguration, error) {
	certificateProfileID := ee.GetCertificateProfileIdUUID()
	if certificateProfileID == uuid.Nil {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end entity certificate profile must be provided")
	}
	certificateProfile, err := s.cp.GetCertificateProfile(ctx, certificateProfileID)
	if err != nil {
		return nil, err
	}

	eeProfileID := ee.GetEndEntityProfileIdUUID()
	if eeProfileID == uuid.Nil {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end entity profile must be provided")
	}
	eeProfile, err := s.eep.GetEndEntityProfile(ctx, eeProfileID)
	if err != nil {
		return nil, err
	}

	caID := ee.GetCertificateAuthorityIdUUID()
	if caID == uuid.Nil {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "end entity certificate authority must be provided")
	}
	ca, err := s.cas.GetCertificateAuthority(ctx, caID)
	if err != nil {
		return nil, err
	}
	return &enrollmentConfiguration{certificateProfile: certificateProfile, endEntityProfile: eeProfile, certificateAuthority: ca}, nil
}

func validateEndEntity(ctx context.Context, cs certificate.Store, ee *eePB.EndEntity, eeProfile *eeProfilePB.EndEntityProfile) error {
	if ee == nil {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "end entity must be provided")
	}
	switch ee.Status {
	case eePB.EndEntityStatus_END_ENTITY_STATUS_NEW, eePB.EndEntityStatus_END_ENTITY_STATUS_FAILED:
	case eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED:
		if err := validateRenewalEligibility(ctx, cs, ee, eeProfile); err != nil {
			return err
		}
	case eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED:
		return enroller.ErrEnrollmentInvalidState.New(ctx, "revoked end entity cannot enroll")
	default:
		return enroller.ErrEnrollmentInvalidState.Errorf(ctx, "end entity status %s does not allow enrollment", ee.Status.String())
	}
	if ee.Status != eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED && ee.RemainingRequests <= 0 {
		return enroller.ErrEnrollmentNoRemainingRequests.New(ctx, "end entity has no remaining enrollment requests available")
	}
	return nil
}

func validateRenewalEligibility(ctx context.Context, cs certificate.Store, ee *eePB.EndEntity, eeProfile *eeProfilePB.EndEntityProfile) error {
	if eeProfile.AllowRenewalBeforeExpirationDays <= 0 {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "end entity is already generated and renewal is not enabled")
	}
	cert, err := latestActiveCertificate(ctx, cs, ee.GetIdUUID())
	if err != nil {
		return err
	}
	if cert == nil {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "end entity has no active certificate for renewal")
	}
	if cert.NotAfter == nil {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "end entity certificate has no expiration")
	}
	now := time.Now()
	notAfter := cert.NotAfter.AsTime()
	if !now.Before(notAfter) {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "end entity certificate has expired")
	}
	window := time.Duration(eeProfile.AllowRenewalBeforeExpirationDays) * 24 * time.Hour
	if now.Before(notAfter.Add(-window)) {
		return enroller.ErrEnrollmentInvalidState.New(ctx, "end entity certificate is not within the renewal window")
	}
	return nil
}

func latestActiveCertificate(ctx context.Context, cs certificate.Store, endEntityID uuid.UUID) (*certificatePB.Certificate, error) {
	certs, err := cs.GetCertificatesByEndEntityID(ctx, endEntityID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var latest *certificatePB.Certificate
	for _, cert := range certs {
		if cert == nil || cert.RevocationMetadata != nil {
			continue
		}
		if cert.NotAfter == nil || !now.Before(cert.NotAfter.AsTime()) {
			continue
		}
		if cert.NotBefore != nil && now.Before(cert.NotBefore.AsTime()) {
			continue
		}
		if latest == nil || cert.NotAfter.AsTime().After(latest.NotAfter.AsTime()) {
			latest = cert
		}
	}
	return latest, nil
}

// ensureEndEntityAbsent rejects an inline end entity whose id or login_id
// already belongs to a persisted end entity. Enrolling onto an existing end
// entity must go through the end_entity_id/login_id selector paths (which
// require the EE password), not a fresh inline create.
func (s *Service) ensureEndEntityAbsent(ctx context.Context, ee *eePB.EndEntity) error {
	if id := ee.GetIdUUID(); id != uuid.Nil {
		if _, err := s.es.GetEndEntity(ctx, id); err == nil {
			return endentity.ErrEndEntityAlreadyExists.New(ctx, "an end entity with this id already exists")
		} else if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return err
		}
	}
	if loginID := strings.TrimSpace(ee.GetLoginId()); loginID != "" {
		if _, err := s.es.GetEndEntityByLoginID(ctx, loginID); err == nil {
			return endentity.ErrEndEntityAlreadyExists.New(ctx, "an end entity with this login id already exists")
		} else if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return err
		}
	}
	return nil
}

func verifyPassword(ctx context.Context, ee *eePB.EndEntity, supplied string) error {
	if ee.Password == "" {
		return nil
	}
	valid, err := password.VerifyPassword(supplied, ee.Password)
	if err != nil {
		return oopsie.In(enroller.ServiceName).Wrapf(ctx, err, "verifying end entity password")
	}
	if !valid {
		return enroller.ErrEnrollmentInvalidData.New(ctx, "password is invalid")
	}
	return nil
}

func approvalProfile(config *enrollmentConfiguration) uuid.NullUUID {
	if id := config.certificateProfile.GetAddEditEndEntityApprovalProfileIdUUID(); id.Valid {
		return id
	}
	return config.certificateAuthority.GetAddEditEndEntityApprovalProfileIdUUID()
}

func (s *Service) queueApproval(ctx context.Context, request *enroller.EnrollRequest, target *enrollmentTarget, rawInline *eePB.EndEntity, approvalProfileID uuid.UUID) (*enrollPB.EnrollmentResponse, error) {
	normalized := proto.CloneOf(request.Enrollment)
	// The request artifact (CSR) is kept in the approval payload. Approval only
	// creates the end entity; the requester then claims issuance with the
	// request_id alone, and the stored artifact is recovered from the work item
	// (competitor-style "add EE, then enroll").

	transient := proto.CloneOf(target.endEntity)
	if transient.GetIdUUID() == uuid.Nil {
		transient.Id = uuid.Must(uuid.NewV7()).String()
	}
	transient.Status = eePB.EndEntityStatus_END_ENTITY_STATUS_WAITING_FOR_APPROVAL
	normalized.EndEntityId = new(transient.Id)

	var pendingEndEntity *eePB.EndEntity
	if target.inline {
		pendingEndEntity = proto.CloneOf(rawInline)
		pendingEndEntity.Id = transient.Id
	}
	pendingMessage, err := marshalApprovalPayload(normalized, pendingEndEntity, request.Protocol)
	if err != nil {
		return nil, err
	}
	pendingData, err := workitem.NewPendingData(ctx, pendingMessage)
	if err != nil {
		return nil, err
	}
	workItemID, err := s.wi.CreateWorkItem(ctx, &authPB.WorkItem{
		ApprovalProfileId: approvalProfileID.String(),
		ResourceType:      authPB.Resource_RESOURCE_END_ENTITY,
		ResourceId:        transient.Id,
		PendingData:       pendingData,
		Description:       fmt.Sprintf("Enrollment for %s", transient.LoginId),
	})
	if err != nil {
		return nil, err
	}
	return &enrollPB.EnrollmentResponse{
		EndEntity: transient,
		// The work item ID doubles as the request handle so the caller can poll
		// GetEnrollmentStatus while approval is pending.
		RequestId: new(workItemID.String()),
	}, nil
}

func marshalApprovalPayload(enrollment *enrollPB.EnrollmentRequest, ee *eePB.EndEntity, protocol certificatePB.IssuingProtocol) (*wrapperspb.BytesValue, error) {
	enrollmentData, err := proto.Marshal(enrollment)
	if err != nil {
		return nil, err
	}
	var endEntityData []byte
	if ee != nil {
		endEntityData, err = proto.Marshal(ee)
		if err != nil {
			return nil, err
		}
	}
	data, err := json.Marshal(approvalPayload{Kind: approvalPayloadKind, Enrollment: enrollmentData, EndEntity: endEntityData, Protocol: int32(protocol)})
	if err != nil {
		return nil, err
	}
	return wrapperspb.Bytes(data), nil
}

func unmarshalApprovalPayload(data []byte) (*enroller.EnrollRequest, bool, error) {
	var payload approvalPayload
	handled, err := workitem.UnmarshalApprovalPayload(data, approvalPayloadKind, &payload)
	if err != nil || !handled {
		return nil, handled, err
	}
	enrollment := &enrollPB.EnrollmentRequest{}
	if err := proto.Unmarshal(payload.Enrollment, enrollment); err != nil {
		return nil, true, err
	}
	var ee *eePB.EndEntity
	if len(payload.EndEntity) > 0 {
		ee = &eePB.EndEntity{}
		if err := proto.Unmarshal(payload.EndEntity, ee); err != nil {
			return nil, true, err
		}
		enrollment.EndEntityId = nil
	}
	return &enroller.EnrollRequest{Enrollment: enrollment, EndEntity: ee, LoginID: payload.LoginID, Protocol: certificatePB.IssuingProtocol(payload.Protocol)}, true, nil
}

// pendingApprovalRequest decodes the enrollment approval payload stored on a
// work item, if the work item carries one.
func pendingApprovalRequest(ctx context.Context, item *authPB.WorkItem) (*enroller.EnrollRequest, bool, error) {
	if !workitem.PendingDataIs(item.GetPendingData(), &wrapperspb.BytesValue{}) {
		return nil, false, nil
	}
	value := &wrapperspb.BytesValue{}
	if err := workitem.UnmarshalPendingData(ctx, item.GetPendingData(), value); err != nil {
		return nil, true, err
	}
	return unmarshalApprovalPayload(value.Value)
}

// issueCertificateForEndEntity issues a certificate for the given end entity.
// It begins a database transaction, selects and locks the end-entity row, and
// only consumes the enrollment counter after IssueCertificate returns
// successfully. This makes concurrent pick-up/renewal safe across instances.
//
// If the CA is inactive or key storage is unavailable, a deferred
// enrollment_request row is created (or updated) and the end-entity counter is
// not consumed. The returned response carries the request_id so the caller can
// poll/claim it later.
func (s *Service) issueCertificateForEndEntity(ctx context.Context, request *enroller.EnrollRequest, target *enrollmentTarget, config *enrollmentConfiguration) (*enrollPB.EnrollmentResponse, error) {
	eeID := target.endEntity.GetIdUUID()

	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return nil, oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}
	defer func(ctx context.Context) { _ = tx.Rollback(ctx) }(ctx)
	ctx = sqlDB.ContextWithTx(ctx, tx)

	// A work-item claim that raced the approval apply found no linked record.
	// Take the approval's advisory lock so this record check cannot interleave
	// with the apply's ensurePendingRequestRecord insert, then adopt a record
	// that landed in the meantime.
	if target.workItemID != uuid.Nil && target.requestRecord == nil {
		if err := s.db.LockEnrollmentApprovalApply(ctx, target.workItemID.String()); err != nil {
			return nil, oopsie.In(enroller.ServiceName).Wrap(ctx, err)
		}
		if record, err := s.ers.GetEnrollmentRequestByWorkItemID(ctx, target.workItemID); err == nil {
			target.requestRecord = record
			target.requestID = record.GetIdUUID()
		} else if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return nil, err
		}
	}

	// If this is a claim, lock the deferred request row first. This serializes
	// concurrent pick-ups of the same request across instances and ensures we
	// see the latest status (e.g. already issued by another instance).
	if target.requestRecord != nil {
		record, err := s.ers.GetEnrollmentRequestForUpdate(ctx, target.requestID)
		if err != nil {
			return nil, err
		}
		target.requestRecord = record
		eeID = record.GetEndEntityIdUUID()
	}

	// Recheck the actual artifact after adopting/refreshing the locked record,
	// before an already-issued return or any signing/counter mutation.
	if request.ExpectedArtifactDigest != nil && (request.Enrollment.GetServerKeyGeneration() != nil || request.Enrollment.GetKeyRecovery() != nil) {
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "request artifact mode no longer matches original enrollment")
	}
	if err := checkArtifact(ctx, s.requestArtifact(request, target), request.ExpectedArtifactDigest); err != nil {
		return nil, err
	}
	current := target.endEntity
	if target.persisted {
		current, err = s.es.GetEndEntityForUpdate(ctx, eeID)
		if err != nil {
			return nil, err
		}
	}
	if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED {
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "end entity was revoked during certificate issuance")
	}
	// Make sure downstream helpers see the locked EE row.
	target.endEntity = current

	// Re-load configuration for the current EE so profile/CA checks use the
	// latest state (e.g. a profile changed by a concurrent approved edit).
	if target.persisted {
		config, err = s.loadConfiguration(ctx, current)
		if err != nil {
			return nil, err
		}
	}
	// If we are claiming a previously issued request, return the certificate
	// without consuming the counter again.
	if target.requestRecord != nil && target.requestRecord.Status == enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_ISSUED {
		cert, err := s.getCertificateForRequest(ctx, target.requestRecord)
		if err != nil {
			return nil, err
		}
		return &enrollPB.EnrollmentResponse{
			Certificate: cert,
			EndEntity:   current,
			RequestId:   new(target.requestRecord.GetId()),
		}, nil
	}
	if target.persisted && request.AutoResetGeneratedEndEntity && current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED {
		if err := s.es.UpdateEndEntity(ctx, &eePB.EndEntity{
			Id:     current.Id,
			Status: eePB.EndEntityStatus_END_ENTITY_STATUS_NEW,
		}, &fieldmaskpb.FieldMask{Paths: []string{"status"}}); err != nil {
			return nil, err
		}
		current, err = s.es.GetEndEntity(ctx, eeID)
		if err != nil {
			return nil, err
		}
		target.endEntity = current
	}

	if err := validateEndEntity(ctx, s.cs, current, config.endEntityProfile); err != nil {
		// If the EE is already GENERATED, the caller may be trying to re-download
		// an existing certificate. Return it if one exists.
		if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_GENERATED {
			resp, certErr := s.enrollmentResponseForEndEntity(ctx, current)
			if certErr != nil {
				return nil, certErr
			}
			if resp.Certificate != nil {
				return resp, nil
			}
		}
		return nil, err
	}
	// Server-side key generation produces the key pair and the request
	// artifact (re-signing a supplied request or synthesizing one from the
	// end entity's provider configuration).
	issuedKey := request.IssuedPrivateKey
	if request.Enrollment.GetServerKeyGeneration() != nil {
		signer, artifact, err := s.generateServerKey(ctx, request, target, current)
		if err != nil {
			return nil, err
		}
		request.Enrollment.Request = artifact
		issuedKey = signer
	}

	current, err = s.applyCSRIdentityToEndEntity(ctx, current, config.endEntityProfile, config.certificateProfile, s.requestArtifact(request, target))
	if err != nil {
		return nil, err
	}
	target.endEntity = current

	ca, err := s.cas.GetCertificateAuthority(ctx, current.GetCertificateAuthorityIdUUID())
	if err != nil {
		return nil, err
	}
	if ca.GetStatus() != caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE {
		if !target.persisted {
			return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "an ephemeral end entity requires an active certificate authority")
		}
		return s.deferEnrollmentRequest(ctx, request, target, current)
	}

	protocol := request.Protocol
	if protocol == certificatePB.IssuingProtocol_ISSUING_PROTOCOL_UNSPECIFIED {
		protocol = certificatePB.IssuingProtocol_ISSUING_PROTOCOL_API
	}
	certificate, err := s.ca.IssueCertificate(ctx, &certificateauthority.IssueRequest{
		CertificateAuthorityID: current.GetCertificateAuthorityIdUUID(),
		CertificateProfileID:   current.GetCertificateProfileIdUUID(),
		EndEntityProfile:       config.endEntityProfile,
		EndEntity:              current,
		SigningRequest:         s.requestArtifact(request, target),
		Protocol:               protocol,
	})
	if err != nil {
		// If the CA or key became inactive between our check and the issue call,
		// treat it as pending so the EE can retry later. All other errors are failures.
		if target.persisted && connect.CodeOf(err) == connect.CodeFailedPrecondition {
			return s.deferEnrollmentRequest(ctx, request, target, current)
		}
		return nil, err
	}

	if target.persisted && !config.certificateAuthority.GetEphemeralEndEntity() && !config.certificateAuthority.GetLeaveEndEntityUnfinished() {
		// The certificate was produced successfully. Consume the counter now.
		current, err = s.consumeEndEntity(ctx, current)
		if err != nil {
			if oopsie.ConnectCodeOf(err) == connect.CodeAborted {
				// Another writer updated the EE while we were issuing. Re-fetch and try
				// once more; we already have a certificate and should finalize the counter.
				current, err = s.es.GetEndEntity(ctx, eeID)
				if err != nil {
					return nil, err
				}
				if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED {
					return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "end entity was revoked during certificate issuance")
				}
				current, err = s.consumeEndEntity(ctx, current)
				if err != nil {
					if oopsie.ConnectCodeOf(err) == connect.CodeAborted {
						return s.resolveAlreadyConsumedEnrollment(ctx, eeID)
					}
					return nil, err
				}
			} else {
				return nil, err
			}
		}
	}

	// Archive the issued private key for key recovery when the end entity is
	// key recoverable. The material is envcrypto-encrypted by the store.
	if err := s.archiveServerKey(ctx, current, certificate.GetIdUUID(), issuedKey); err != nil {
		return nil, err
	}

	requestRecord, err := s.fulfillRequestRecord(ctx, request, target, certificate)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}

	resp := &enrollPB.EnrollmentResponse{Certificate: certificate, EndEntity: current}
	if requestRecord != nil {
		resp.RequestId = new(requestRecord.GetId())
	}
	if kg := request.Enrollment.GetServerKeyGeneration(); kg != nil && issuedKey != nil {
		keyData, err := x509.MarshalPKCS8PrivateKey(issuedKey)
		if err != nil {
			return nil, oopsie.In(enroller.ServiceName).Wrapf(ctx, err, "serializing server-generated key")
		}
		resp.Keystore, err = buildKeystore(ctx, kg.GetKeystoreFormat(), keyData, certificate.GetCertificateChain(), keystorePassword(kg.GetKeystorePassword(), request.Password, firstNonEmpty(request.EndEntity.GetPassword(), current.GetPasswordClear())))
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

func (s *Service) applyCSRIdentityToEndEntity(ctx context.Context, entity *eePB.EndEntity, profile *eeProfilePB.EndEntityProfile, certificateProfile *certificateProfilePB.CertificateProfile, artifact *caPB.CertificateAuthorityArtifact) (*eePB.EndEntity, error) {
	if entity == nil || profile == nil || entity.GetProviderId() != string(x509Provider.ID) || profile.GetProviderId() != string(x509Provider.ID) {
		return entity, nil
	}

	certificateConfig := &x509v1.CertificateProfileConfig{}
	if certificateProfile.GetProviderConfig() != nil {
		if err := certificateProfile.GetProviderConfig().UnmarshalTo(certificateConfig); err != nil {
			return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
		}
	}
	profileConfig := &x509v1.EndEntityProfileConfig{}
	if profile.GetProviderConfig() == nil {
		return nil, enroller.ErrEnrollmentInvalidData.New(ctx, "x509 end entity profile config is required")
	}
	if err := profile.GetProviderConfig().UnmarshalTo(profileConfig); err != nil {
		return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}
	if len(profileConfig.GetSubjectDnAttributes()) == 0 && len(profileConfig.GetSubjectAlternativeNameAttributes()) == 0 {
		return entity, nil
	}

	dn, san, err := x509Provider.EndEntityIdentityFromSigningRequest(artifact)
	if err != nil {
		return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}
	entityConfig := &x509v1.EndEntityConfig{}
	if entity.GetProviderConfig() != nil {
		if err := entity.GetProviderConfig().UnmarshalTo(entityConfig); err != nil {
			return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
		}
	}
	if certificateConfig.GetAllowCsrSubjectDnOverride() && len(profileConfig.GetSubjectDnAttributes()) > 0 && len(dn) > 0 {
		entityConfig.SubjectDnAttributes = dn
	}
	if x509Provider.CSRExtensionPermitted(oids.OidSubjectAltName, certificateConfig) && len(profileConfig.GetSubjectAlternativeNameAttributes()) > 0 && len(san) > 0 {
		entityConfig.SubjectAlternativeNameAttributes = san
	}
	entityConfig, err = x509Provider.ApplyEndEntityProfileConfig(entityConfig, profileConfig)
	if err != nil {
		return nil, enroller.ErrEnrollmentPolicyValidation.Wrap(ctx, err)
	}
	packed, err := anypb.New(entityConfig)
	if err != nil {
		return nil, enroller.ErrEnrollmentInvalidData.Wrap(ctx, err)
	}
	updated := proto.CloneOf(entity)
	updated.ProviderConfig = packed
	if entity.GetIdUUID() == uuid.Nil {
		return updated, nil
	}
	if err := s.es.UpdateEndEntity(ctx, updated, &fieldmaskpb.FieldMask{Paths: []string{"provider_config"}}); err != nil {
		return nil, err
	}
	return s.es.GetEndEntity(ctx, entity.GetIdUUID())
}

func (s *Service) requestArtifact(request *enroller.EnrollRequest, target *enrollmentTarget) *caPB.CertificateAuthorityArtifact {
	if target.requestRecord != nil && target.requestRecord.Request != nil {
		return target.requestRecord.Request
	}
	return request.Enrollment.Request
}

func (s *Service) buildNewRequestRecord(_ context.Context, target *enrollmentTarget, request *enroller.EnrollRequest) *enrollPB.EnrollmentRequestRecord {
	artifact := s.requestArtifact(request, target)
	protocol := request.Protocol
	if protocol == certificatePB.IssuingProtocol_ISSUING_PROTOCOL_UNSPECIFIED {
		protocol = certificatePB.IssuingProtocol_ISSUING_PROTOCOL_API
	}
	return &enrollPB.EnrollmentRequestRecord{
		Id:          uuid.Must(uuid.NewV7()).String(),
		EndEntityId: target.endEntity.GetId(),
		Status:      enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_PENDING,
		Request:     artifact,
		Protocol:    protocol,
		WorkItemId:  helpers.NullUUIDToString(uuid.NullUUID{UUID: target.workItemID, Valid: target.workItemID != uuid.Nil}),
	}
}

func (s *Service) persistRequestRecord(ctx context.Context, target *enrollmentTarget, record *enrollPB.EnrollmentRequestRecord) (*enrollPB.EnrollmentRequestRecord, error) {
	if target.requestRecord != nil {
		if err := s.ers.UpdateEnrollmentRequest(ctx, record); err != nil {
			return nil, err
		}
		return record, nil
	}
	id, err := s.ers.CreateEnrollmentRequest(ctx, record)
	if err != nil {
		return nil, err
	}
	record.Id = id.String()
	return record, nil
}

func (s *Service) getCertificateForRequest(ctx context.Context, record *enrollPB.EnrollmentRequestRecord) (*certificatePB.Certificate, error) {
	certID := record.GetCertificateIdUUID()
	if !certID.Valid {
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "request record has no certificate")
	}
	return s.cs.GetCertificate(ctx, certID.UUID)
}

// deferEnrollmentRequest creates or updates a deferred enrollment request
// record, commits the transaction, and returns a pending response. The end
// entity counter is not consumed.
func (s *Service) deferEnrollmentRequest(ctx context.Context, request *enroller.EnrollRequest, target *enrollmentTarget, current *eePB.EndEntity) (*enrollPB.EnrollmentResponse, error) {
	record := target.requestRecord
	if record == nil {
		record = s.buildNewRequestRecord(ctx, target, request)
	}
	record.Status = enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_PENDING
	record.CertificateId = nil

	// A server-generated key (e.g. EST serverkeygen) cannot be carried on the
	// deferred request. Archive it now so the key backing the stored request
	// artifact remains recoverable when issuance completes later.
	if err := s.archiveServerKey(ctx, current, uuid.Nil, request.IssuedPrivateKey); err != nil {
		return nil, err
	}

	if _, err := s.persistRequestRecord(ctx, target, record); err != nil {
		return nil, err
	}

	tx, ok := sqlDB.TxFromContext(ctx)
	if !ok {
		return nil, oopsie.In(enroller.ServiceName).New(ctx, "no transaction in context for deferred enrollment")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}

	return &enrollPB.EnrollmentResponse{
		EndEntity: current,
		RequestId: new(record.GetId()),
	}, nil
}

func (s *Service) fulfillRequestRecord(ctx context.Context, request *enroller.EnrollRequest, target *enrollmentTarget, certificate *certificatePB.Certificate) (*enrollPB.EnrollmentRequestRecord, error) {
	record := target.requestRecord
	if record == nil {
		if target.workItemID == uuid.Nil {
			// Immediate issuance for a new request does not create a durable
			// record.
			return nil, nil
		}
		// The claim raced the approval apply and won the advisory lock.
		// Persist the fulfilled record linked to the work item so the apply's
		// insert observes it instead of writing a pending duplicate.
		record = s.buildNewRequestRecord(ctx, target, request)
	}
	record.Status = enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_ISSUED
	record.CertificateId = new(certificate.GetId())
	return s.persistRequestRecord(ctx, target, record)
}

// resolveAlreadyConsumedEnrollment is called when the enrollment counter was
// consumed by another concurrent request. It returns the certificate that was
// (or will be) issued for the EE, or the EE in a pending state if the issuing
// request is still in flight.
func (s *Service) resolveAlreadyConsumedEnrollment(ctx context.Context, id uuid.UUID) (*enrollPB.EnrollmentResponse, error) {
	current, err := s.es.GetEndEntity(ctx, id)
	if err != nil {
		return nil, err
	}
	if current.Status == eePB.EndEntityStatus_END_ENTITY_STATUS_REVOKED {
		return nil, enroller.ErrEnrollmentInvalidState.New(ctx, "end entity was revoked during certificate issuance")
	}
	return s.enrollmentResponseForEndEntity(ctx, current)
}

func (s *Service) consumeEndEntity(ctx context.Context, ee *eePB.EndEntity) (*eePB.EndEntity, error) {
	var expected *time.Time
	if ee.UpdatedAt != nil {
		t := ee.UpdatedAt.AsTime()
		expected = &t
	}
	if _, _, err := s.es.ConsumeEndEntityEnrollmentRequest(ctx, ee.GetIdUUID(), expected); err != nil {
		return nil, err
	}
	return s.es.GetEndEntity(ctx, ee.GetIdUUID())
}

func (s *Service) WorkItemHandler() workitem.Handler {
	return &enrollmentWorkItemHandler{service: s}
}

type enrollmentWorkItemHandler struct {
	service *Service
}

func (h *enrollmentWorkItemHandler) OnWorkItemApproved(ctx context.Context, item *authPB.WorkItem) error {
	if item == nil {
		return nil
	}
	request, handled, err := pendingApprovalRequest(ctx, item)
	if err != nil || !handled {
		return err
	}
	// Approval creates the end entity only. The request artifact is captured
	// here and persisted as a request record after the end entity exists, so
	// the enrollment stays claimable by end entity lookup and by request ID;
	// resolveTarget recovers it from the record.
	var artifact *caPB.CertificateAuthorityArtifact
	protocol := request.Protocol
	if request.Enrollment != nil {
		artifact = request.Enrollment.Request
		request.Enrollment.Request = nil
	}
	// The Add/Edit work item may be retried or replayed. If the target end
	// entity already exists, the mutation has already been applied and there
	// is nothing more for this handler to do beyond ensuring the request
	// record exists.
	if request.EndEntity != nil && request.EndEntity.Id != "" {
		existing, err := h.service.es.GetEndEntity(ctx, request.EndEntity.GetIdUUID())
		if err == nil {
			return h.service.ensurePendingRequestRecord(ctx, existing, artifact, protocol, item.GetIdUUID())
		} else if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
			return err
		}
	}
	// The apply run carries the work item so a deferred request record
	// (e.g. an unavailable CA or server-side key generation) is linked at
	// creation and resolveWorkItemTarget adopts it deterministically.
	request.WorkItemID = item.GetIdUUID()
	resp, err := h.service.enroll(ctx, request, true)
	if err != nil {
		return err
	}
	return h.service.ensurePendingRequestRecord(ctx, resp.GetEndEntity(), artifact, protocol, item.GetIdUUID())
}

// ensurePendingRequestRecord persists a pending enrollment request record
// carrying the stored request artifact once the end entity exists. The record
// is linked to the work item so claim and status paths resolve the approved
// request deterministically; a record already linked to this work item makes
// approval replays idempotent.
func (s *Service) ensurePendingRequestRecord(ctx context.Context, ee *eePB.EndEntity, artifact *caPB.CertificateAuthorityArtifact, protocol certificatePB.IssuingProtocol, workItemID uuid.UUID) error {
	if ee == nil || artifact == nil {
		return nil
	}
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}
	defer func(ctx context.Context) { _ = tx.Rollback(ctx) }(ctx)
	ctx = sqlDB.ContextWithTx(ctx, tx)
	// A transaction-scoped advisory lock serializes applies and replays of
	// the same approval so the existence check and insert cannot interleave.
	if err := s.db.LockEnrollmentApprovalApply(ctx, workItemID.String()); err != nil {
		return oopsie.In(enroller.ServiceName).Wrap(ctx, err)
	}
	if _, err := s.ers.GetEnrollmentRequestByWorkItemID(ctx, workItemID); err == nil {
		return tx.Commit(ctx)
	} else if oopsie.ConnectCodeOf(err) != connect.CodeNotFound {
		return err
	}
	if protocol == certificatePB.IssuingProtocol_ISSUING_PROTOCOL_UNSPECIFIED {
		protocol = certificatePB.IssuingProtocol_ISSUING_PROTOCOL_API
	}
	_, err = s.ers.CreateEnrollmentRequest(ctx, &enrollPB.EnrollmentRequestRecord{
		Id:          uuid.Must(uuid.NewV7()).String(),
		EndEntityId: ee.GetId(),
		Status:      enrollPB.EnrollmentRequestStatus_ENROLLMENT_REQUEST_STATUS_PENDING,
		Request:     artifact,
		Protocol:    protocol,
		WorkItemId:  new(workItemID.String()),
	})
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (h *enrollmentWorkItemHandler) OnWorkItemRejected(context.Context, *authPB.WorkItem) error {
	return nil
}
