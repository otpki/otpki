package local

import (
	"context"
	"errors"
	"slices"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"buf.build/go/protovalidate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/otpki/otpki-pkg/oopsie"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/database"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/auth/approvalprofile"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/otpki/otpki/pkg/config"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/pgprotopaginate/paginate"
	"google.golang.org/protobuf/types/known/anypb"
)

type Store struct {
	db        database.Querier
	ap        approvalprofile.Store
	registry  *workitem.HandlerRegistry
	config    config.Config
	validator protovalidate.Validator
}

func NewStore(db database.Querier, ap approvalprofile.Store, registry *workitem.HandlerRegistry, config config.Config, validator protovalidate.Validator) *Store {
	return &Store{db: db, ap: ap, registry: registry, config: config, validator: validator}
}

func (s *Store) CreateWorkItem(ctx context.Context, wi *authPB.WorkItem) (uuid.UUID, error) {
	model, err := workitem.ProtoToModel(ctx, wi)
	if err != nil {
		return uuid.UUID{}, oopsie.In(workitem.ServiceName).Wrap(ctx, err)
	}
	id, err := s.db.InsertWorkItem(ctx, sqlDB.WorkItemToInsertParams(model))
	if err != nil {
		return uuid.UUID{}, oopsie.In(workitem.ServiceName).Wrap(ctx, err)
	}
	return id, nil
}

func (s *Store) UpdateWorkItemPendingData(ctx context.Context, id uuid.UUID, pendingData *anypb.Any) (*authPB.WorkItem, error) {
	if pendingData == nil || pendingData.TypeUrl == "" {
		return nil, workitem.ErrWorkItemInvalidData.New(ctx, "pending data is required")
	}

	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "beginning transaction for %s", id)
	}

	// Tx starts
	ctx = sqlDB.ContextWithTx(ctx, tx)
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	// Query for work item and unpack it's unmodified payload
	row, err := s.db.SelectWorkItem(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, workitem.ErrWorkItemNotFound.Wrapf(ctx, err, "selecting work item %s", id)
		}
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "selecting work item %s", id)
	}
	// FAILED items stay editable: amending the payload is the fix path for an
	// apply error, and returns the item to PENDING for re-approval.
	wasFailed := authPB.WorkItemStatus(row.WorkItem.Status) == authPB.WorkItemStatus_WORK_ITEM_STATUS_FAILED
	if !wasFailed && authPB.WorkItemStatus(row.WorkItem.Status) != authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING {
		return nil, workitem.ErrWorkItemNotPending.Errorf(ctx, "work item %s has status %d", id, row.WorkItem.Status)
	}
	oldData, err := workitem.UnmarshalPendingDataBlob(ctx, row.WorkItem.PendingData)
	if err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "decoding existing pending data for work item %s", id)
	}
	if oldData == nil || oldData.TypeUrl != pendingData.TypeUrl {
		return nil, workitem.ErrWorkItemPendingDataTypeMismatch.Errorf(
			ctx, "work item %s carries %q, got %q", id, oldData.GetTypeUrl(), pendingData.TypeUrl,
		)
	}

	// If auth enabled, check current approver principal against approval profile
	ap, err := s.ap.GetApprovalProfile(ctx, row.WorkItem.ApprovalProfileID)
	if err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "getting approval profile %s", row.WorkItem.ApprovalProfileID)
	}
	if s.config.Auth.Enabled {
		principal, ok := auth.UserPrincipalFromContext(ctx)
		if !ok || principal == nil || principal.User == nil {
			return nil, workitem.ErrWorkItemUnauthenticated.New(ctx, "no authenticated user in context")
		}
		if !isAuthorizedApprover(principal, ap) {
			return nil, workitem.ErrWorkItemUnauthorized.New(ctx, "user is not an authorized approver")
		}
	}

	// Get incoming anypb, unmarshall to proto msg
	newMsg, err := pendingData.UnmarshalNew()
	if err != nil {
		return nil, workitem.ErrWorkItemInvalidData.Wrapf(ctx, err, "decoding pending data for work item %s", id)
	}

	// Proto validate incoming
	if err := s.validator.Validate(newMsg); err != nil {
		return nil, workitem.ErrWorkItemInvalidData.Wrapf(ctx, err, "validating pending data for work item %s", id)
	}

	// Marshall anypb
	blob, err := workitem.MarshalPendingDataBlob(ctx, pendingData)
	if err != nil {
		return nil, err
	}
	err = s.db.UpdateWorkItemPendingData(ctx, sqlDB.UpdateWorkItemPendingDataParams{
		ID:          id,
		PendingData: blob,
	})
	if err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "updating pending data for work item %s", id)
	}

	// Delete prior approvals, content has been mutated
	if err := s.db.DeleteWorkItemApprovals(ctx, id); err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "resetting approvals for work item %s", id)
	}

	if wasFailed {
		if err := s.db.UpdateWorkItemStatusAndReason(ctx, sqlDB.UpdateWorkItemStatusAndReasonParams{
			ID:           id,
			Status:       int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING),
			StatusReason: "",
		}); err != nil {
			return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "returning work item %s to pending", id)
		}
		row.WorkItem.Status = int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING)
		row.WorkItem.StatusReason = ""
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "committing transaction")
	}

	row.WorkItem.PendingData = blob
	return workitem.ModelToProtoWithApprovals(ctx, &row.WorkItem, nil)
}

func (s *Store) GetWorkItem(ctx context.Context, id uuid.UUID) (*authPB.WorkItem, error) {
	row, err := s.db.SelectWorkItem(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, workitem.ErrWorkItemNotFound.Wrapf(ctx, err, "selecting work item %s", id)
		}
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "selecting work item %s", id)
	}
	approvals, err := s.db.SelectWorkItemApprovals(ctx, id)
	if err != nil {
		return nil, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "selecting approvals for work item %s", id)
	}
	return workitem.ModelToProtoWithApprovals(ctx, &row.WorkItem, approvals)
}

func (s *Store) GetWorkItemList(ctx context.Context, query *queryPB.PaginationRequest) ([]*authPB.WorkItem, *queryPB.PaginationResponse, error) {
	return paginate.ProtoPaginate(
		ctx, s.db.Conn(), nil, "work_items", query,
		func(model *sqlDB.WorkItem) (*authPB.WorkItem, error) {
			approvals, err := s.db.SelectWorkItemApprovals(ctx, model.ID)
			if err != nil {
				return nil, err
			}
			return workitem.ModelToProtoWithApprovals(ctx, model, approvals)
		},
	)
}

func (s *Store) ApproveWorkItem(ctx context.Context, id uuid.UUID) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "starting transaction")
	}
	defer func(tx pgx.Tx, ctx context.Context) {
		_ = tx.Rollback(ctx)
	}(tx, ctx)

	qtx := s.db.WithTx(tx)

	row, err := qtx.SelectWorkItem(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return workitem.ErrWorkItemNotFound.Wrapf(ctx, err, "selecting work item %s", id)
		}
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "selecting work item %s", id)
	}
	status := authPB.WorkItemStatus(row.WorkItem.Status)
	// A FAILED work item was approved already; approving it again retries the
	// apply step without recording another approval.
	retry := status == authPB.WorkItemStatus_WORK_ITEM_STATUS_FAILED
	if status != authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING && !retry {
		return workitem.ErrWorkItemNotPending.Errorf(ctx, "work item %s has status %d", id, row.WorkItem.Status)
	}

	ap, err := s.ap.GetApprovalProfile(ctx, row.WorkItem.ApprovalProfileID)
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "getting approval profile %s", row.WorkItem.ApprovalProfileID)
	}

	if s.config.Auth.Enabled { // Gate auth-requiring operations on it being enabled
		principal, ok := auth.UserPrincipalFromContext(ctx)
		if !ok || principal == nil || principal.User == nil {
			return workitem.ErrWorkItemUnauthenticated.New(ctx, "no authenticated user in context")
		}
		if !isAuthorizedApprover(principal, ap) {
			return workitem.ErrWorkItemUnauthorized.New(ctx, "user is not an authorized approver")
		}

		if !retry {
			err = qtx.InsertWorkItemApproval(ctx, sqlDB.WorkItemApprovalToInsertParams(workitem.ProtoToWorkItemApproval(id, principal.User)))
			if err != nil {
				if pgErr, ok2 := errors.AsType[*pgconn.PgError](err); ok2 && pgErr.Code == "23505" {
					return workitem.ErrWorkItemAlreadyApproved.Wrap(ctx, err)
				}
				return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "inserting approval for work item %s", id)
			}

			count, err := qtx.CountWorkItemApprovals(ctx, id)
			if err != nil {
				return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "counting approvals for work item %s", id)
			}
			if count < int64(ap.NumApprovalsRequired) {
				if err := tx.Commit(ctx); err != nil {
					return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "committing transaction")
				}
				return nil
			}
		}
	}

	// Threshold met (or retrying a failed apply)
	err = qtx.UpdateWorkItemStatusAndReason(ctx, sqlDB.UpdateWorkItemStatusAndReasonParams{
		ID:           id,
		Status:       int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_APPROVED),
		StatusReason: "",
	})
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "updating work item %s status to approved", id)
	}
	row.WorkItem.Status = int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_APPROVED)
	row.WorkItem.StatusReason = ""

	workItemProto, err := workitem.ModelToProto(ctx, &row.WorkItem)
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "converting work item %s to proto", id)
	}

	handlers, ok := s.registry.Get(authPB.Resource(row.WorkItem.ResourceType))
	if !ok {
		return workitem.ErrWorkItemHandlerNotFound.Errorf(ctx, "resource type %d", row.WorkItem.ResourceType)
	}

	if err := tx.Commit(ctx); err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "committing transaction")
	}
	for _, h := range handlers {
		if err := h.OnWorkItemApproved(ctx, workItemProto); err != nil {
			// The apply step runs outside the approval transaction, so a
			// failure must not strand the item in APPROVED. Record the error
			// and mark it FAILED so it stays editable and retryable.
			if uerr := s.db.UpdateWorkItemStatusAndReason(ctx, sqlDB.UpdateWorkItemStatusAndReasonParams{
				ID:           id,
				Status:       int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_FAILED),
				StatusReason: err.Error(),
			}); uerr != nil {
				return oopsie.In(workitem.ServiceName).Wrapf(ctx, uerr, "marking work item %s failed after apply error %v", id, err)
			}
			return err
		}
	}
	return nil
}

func (s *Store) RejectWorkItem(ctx context.Context, id uuid.UUID) error {
	tx, err := s.db.Conn().Begin(ctx)
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "starting transaction")
	}
	defer func(tx pgx.Tx, ctx context.Context) {
		_ = tx.Rollback(ctx)
	}(tx, ctx)

	qtx := s.db.WithTx(tx)

	row, err := qtx.SelectWorkItem(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return workitem.ErrWorkItemNotFound.Wrapf(ctx, err, "selecting work item %s", id)
		}
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "selecting work item %s", id)
	}
	// FAILED items can still be rejected, e.g. when the apply error is
	// unfixable and the request should be abandoned.
	if authPB.WorkItemStatus(row.WorkItem.Status) != authPB.WorkItemStatus_WORK_ITEM_STATUS_PENDING &&
		authPB.WorkItemStatus(row.WorkItem.Status) != authPB.WorkItemStatus_WORK_ITEM_STATUS_FAILED {
		return workitem.ErrWorkItemNotPending.Errorf(ctx, "work item %s has status %d", id, row.WorkItem.Status)
	}

	ap, err := s.ap.GetApprovalProfile(ctx, row.WorkItem.ApprovalProfileID)
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "getting approval profile %s", row.WorkItem.ApprovalProfileID)
	}

	if s.config.Auth.Enabled {
		principal, ok := auth.UserPrincipalFromContext(ctx)
		if !ok || principal == nil || principal.User == nil {
			return workitem.ErrWorkItemUnauthenticated.New(ctx, "no authenticated user in context")
		}
		if !isAuthorizedApprover(principal, ap) {
			return workitem.ErrWorkItemUnauthorized.New(ctx, "user is not an authorized approver")
		}
	}

	err = qtx.UpdateWorkItemStatus(ctx, sqlDB.UpdateWorkItemStatusParams{
		ID:     id,
		Status: int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_REJECTED),
	})
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "updating work item %s status to rejected", id)
	}
	row.WorkItem.Status = int32(authPB.WorkItemStatus_WORK_ITEM_STATUS_REJECTED)

	workItemProto, err := workitem.ModelToProto(ctx, &row.WorkItem)
	if err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "converting work item %s to proto", id)
	}

	if err := tx.Commit(ctx); err != nil {
		return oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "committing transaction")
	}

	handlers, ok := s.registry.Get(authPB.Resource(row.WorkItem.ResourceType))
	if !ok {
		return workitem.ErrWorkItemHandlerNotFound.Errorf(ctx, "resource type %d", row.WorkItem.ResourceType)
	}
	for _, h := range handlers {
		if err := h.OnWorkItemRejected(ctx, workItemProto); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) IsCurrentUserValidApprover(ctx context.Context, approvalProfileID uuid.UUID) (bool, error) {
	ap, err := s.ap.GetApprovalProfile(ctx, approvalProfileID)
	if err != nil {
		return false, err
	}
	if !s.config.Auth.Enabled { // Anyone can approve when auth disabled
		return true, nil
	}
	principal, ok := auth.UserPrincipalFromContext(ctx)
	if !ok || principal == nil || principal.User == nil {
		return false, nil
	}
	return isAuthorizedApprover(principal, ap), nil
}

func (s *Store) CountWorkItemsByResourceAndStatus(ctx context.Context, resourceType authPB.Resource, resourceID uuid.UUID, status authPB.WorkItemStatus) (int64, error) {
	count, err := s.db.CountWorkItemsByResourceAndStatus(ctx, sqlDB.CountWorkItemsByResourceAndStatusParams{
		ResourceType: int32(resourceType),
		ResourceID:   resourceID,
		Status:       int32(status),
	})
	if err != nil {
		return 0, oopsie.In(workitem.ServiceName).Wrapf(ctx, err, "counting work items for resource type %d, id %s, status %d", resourceType, resourceID, status)
	}
	return count, nil
}

func isAuthorizedApprover(principal *auth.UserPrincipal, ap *authPB.ApprovalProfile) bool {
	// If no approvers are configured, nobody can approve
	if len(ap.ApproverUserIds) == 0 && len(ap.ApproverGroupIds) == 0 && len(ap.ApproverRoleIds) == 0 {
		return false
	}
	// Check direct user authorization
	if slices.Contains(ap.GetApproverUserIdsUUID(), principal.User.GetIdUUID()) {
		return true
	}
	// Check group authorization
	for _, g := range principal.Groups {
		if slices.Contains(ap.GetApproverGroupIdsUUID(), g.GetIdUUID()) {
			return true
		}
	}
	// Check role authorization
	for _, r := range principal.Roles {
		if slices.Contains(ap.GetApproverRoleIdsUUID(), r.GetIdUUID()) {
			return true
		}
	}
	return false
}
