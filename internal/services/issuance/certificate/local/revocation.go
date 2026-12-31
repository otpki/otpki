package local

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	certificatePB "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/publishers"
	"github.com/samber/oops"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const revocationPayloadKind = "otpki.certificate.revocation.v1"

type revocationPayload struct {
	Kind     string                             `json:"kind"`
	Reason   string                             `json:"reason,omitempty"`
	BySerial *certificate.RevokeBySerialRequest `json:"by_serial,omitempty"`
}

type approvedRevocationKey struct{}

func (s *Service) RevokeCertificates(ctx context.Context, ids []uuid.UUID, reason string) ([]uuid.UUID, error) {
	dbCtx, commit, abort, err := s.db.Conn().BeginWork(ctx)
	if err != nil {
		return nil, err
	}
	defer abort()

	var pending, revoked []uuid.UUID
	revokedAt := time.Now()
	sortedIDs := slices.Clone(ids)
	slices.SortFunc(sortedIDs, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	for _, id := range sortedIDs {
		cert, err := s.GetCertificate(dbCtx, id)
		if err != nil {
			return nil, err
		}
		metadata := cert.GetIssuanceMetadata()
		if metadata == nil {
			return nil, certificate.ErrCertificateInvalidData.Errorf(ctx, "certificate %s was not issued by this system", id)
		}
		if !certificate.IsParentRevocation(ctx) {
			approval, err := s.revocationApproval(dbCtx, cert, metadata.GetIssuedByCertificateAuthorityIdUUID(), id)
			if err != nil {
				return nil, err
			}
			if approval.Valid {
				itemID, err := s.queueRevocation(dbCtx, approval.UUID, id, fmt.Sprintf("Revocation of certificate %s", id), revocationPayload{Reason: reason})
				if err != nil {
					return nil, err
				}
				pending = append(pending, itemID)
				continue
			}
		}
		applied, err := s.applyRevocation(dbCtx, certificateRevocationParams(cert, revokedAt, reason), cert)
		if err != nil {
			return nil, err
		}
		if applied {
			revoked = append(revoked, id)
		}
	}
	return pending, s.finishRevocation(ctx, dbCtx, commit, revoked)
}

func (s *Service) RevokeCertificateBySerial(ctx context.Context, request certificate.RevokeBySerialRequest) (uuid.NullUUID, error) {
	dbCtx, commit, abort, err := s.db.Conn().BeginWork(ctx)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	defer abort()

	params, cert, err := s.resolveSerialRevocation(dbCtx, request)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	target := cert.GetIdUUID()
	if target == uuid.Nil {
		// External revocations have no certificate ID. Bind approval to the issuer key and serial.
		serial := params.SerialNumber
		if number := certificate.SerialToNumeric(serial); number != nil {
			serial = number.String()
		}
		target = uuid.NewSHA1(params.KeyID, []byte(params.CertificateAuthorityID.String()+"/"+serial))
	}
	approval, err := s.revocationApproval(dbCtx, cert, params.CertificateAuthorityID, target)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	if approval.Valid {
		request.KeyID = uuid.NullUUID{UUID: params.KeyID, Valid: true}
		request.IssuerKeyHash = ""
		request.SerialNumber = params.SerialNumber
		itemID, err := s.queueRevocation(dbCtx, approval.UUID, target,
			fmt.Sprintf("Revocation of certificate serial %s issued by CA %s", params.SerialNumber, params.CertificateAuthorityID),
			revocationPayload{BySerial: &request})
		if err != nil {
			return uuid.NullUUID{}, err
		}
		if err := commit(); err != nil {
			return uuid.NullUUID{}, err
		}
		return uuid.NullUUID{UUID: itemID, Valid: true}, nil
	}
	applied, err := s.applyRevocation(dbCtx, params, cert)
	if err != nil {
		return uuid.NullUUID{}, err
	}
	var revoked []uuid.UUID
	if applied && cert != nil {
		revoked = []uuid.UUID{cert.GetIdUUID()}
	}
	return uuid.NullUUID{}, s.finishRevocation(ctx, dbCtx, commit, revoked)
}

func (s *Service) finishRevocation(ctx, dbCtx context.Context, commit func() error, revoked []uuid.UUID) error {
	if _, transactional := publishers.TransactionalOutboxFromContext(ctx); transactional {
		if err := s.publishRevokedCertificates(dbCtx, revoked); err != nil {
			return err
		}
		return commit()
	}
	if err := commit(); err != nil {
		return err
	}
	return s.publishRevokedCertificates(ctx, revoked)
}

func (s *Service) publishRevokedCertificates(ctx context.Context, ids []uuid.UUID) error {
	var publishErr error
	for _, id := range ids {
		cert, err := s.GetCertificate(ctx, id)
		if err == nil {
			err = s.publishRevokedCertificate(ctx, cert)
		}
		publishErr = oops.Join(publishErr, err)
	}
	return publishErr
}

func (s *Service) revocationApproval(ctx context.Context, cert *certificatePB.Certificate, caID, target uuid.UUID) (uuid.NullUUID, error) {
	var approval uuid.NullUUID
	if profileID := cert.GetIssuanceMetadata().GetIssuedFromCertificateProfileIdUUID(); profileID != uuid.Nil {
		profile, err := s.certificateProfiles.GetCertificateProfile(ctx, profileID)
		if err != nil {
			return approval, err
		}
		approval = profile.GetRevocationApprovalProfileIdUUID()
	}
	if !approval.Valid && caID != uuid.Nil {
		ca, err := s.certificateAuthorities.GetCertificateAuthority(ctx, caID)
		if err != nil {
			return approval, err
		}
		approval = ca.GetRevocationApprovalProfileIdUUID()
	}
	if item, ok := ctx.Value(approvedRevocationKey{}).(*authPB.WorkItem); ok {
		if item.GetResourceIdUUID() != target || (approval.Valid && item.GetApprovalProfileIdUUID() != approval.UUID) {
			return uuid.NullUUID{}, certificate.ErrCertificateInvalidData.New(ctx, "revocation target or approval profile changed")
		}
		return uuid.NullUUID{}, nil
	}
	return approval, nil
}

func (s *Service) queueRevocation(ctx context.Context, approvalID, target uuid.UUID, description string, payload revocationPayload) (uuid.UUID, error) {
	payload.Kind = revocationPayloadKind
	data, err := json.Marshal(payload)
	if err != nil {
		return uuid.Nil, err
	}
	pending, err := workitem.NewPendingData(ctx, wrapperspb.Bytes(data))
	if err != nil {
		return uuid.Nil, err
	}
	blob, err := workitem.MarshalPendingDataBlob(ctx, pending)
	if err != nil {
		return uuid.Nil, err
	}
	if err := s.db.LockCertificateRevocationWorkItem(ctx, target.String()); err != nil {
		return uuid.Nil, err
	}
	existing, err := s.db.SelectWorkItemsByResourceAndStatus(ctx, sqlDB.SelectWorkItemsByResourceAndStatusParams{
		ResourceType: int32(authPB.Resource_RESOURCE_CERTIFICATE), ResourceID: target,
		Status: int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING),
	})
	if err != nil {
		return uuid.Nil, err
	}
	for _, row := range existing {
		if row.WorkItem.ApprovalProfileID == approvalID && bytes.Equal(row.WorkItem.PendingData, blob) {
			return row.WorkItem.ID, nil
		}
	}
	return s.workItems.CreateWorkItem(ctx, &authPB.WorkItem{
		ApprovalProfileId: approvalID.String(), ResourceType: authPB.Resource_RESOURCE_CERTIFICATE,
		ResourceId: target.String(), Description: description, PendingData: pending,
	})
}

type RevocationHandler struct {
	Store  certificate.Store
	Outbox publishers.TransactionalOutbox
}

func (h RevocationHandler) OnWorkItemApproved(ctx context.Context, item *authPB.WorkItem) error {
	var data wrapperspb.BytesValue
	if !workitem.PendingDataIs(item.GetPendingData(), &data) {
		return workitem.ErrWorkItemInvalidData.New(ctx, "expected certificate revocation payload")
	}
	if err := workitem.UnmarshalPendingData(ctx, item.GetPendingData(), &data); err != nil {
		return err
	}
	var payload revocationPayload
	handled, err := workitem.UnmarshalApprovalPayload(data.Value, revocationPayloadKind, &payload)
	if err != nil {
		return err
	}
	if !handled {
		return workitem.ErrWorkItemInvalidData.New(ctx, "expected certificate revocation payload")
	}
	ctx = publishers.WithTransactionalOutbox(context.WithValue(ctx, approvedRevocationKey{}, item), h.Outbox)
	if payload.BySerial != nil {
		_, err = h.Store.RevokeCertificateBySerial(ctx, *payload.BySerial)
	} else {
		_, err = h.Store.RevokeCertificates(ctx, []uuid.UUID{item.GetResourceIdUUID()}, payload.Reason)
	}
	return err
}

func (RevocationHandler) OnWorkItemRejected(context.Context, *authPB.WorkItem) error {
	return nil
}
