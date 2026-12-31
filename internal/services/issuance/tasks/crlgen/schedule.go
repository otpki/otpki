package crlgen

import (
	"context"
	"errors"
	"fmt"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/hibiken/asynq"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	taskPB "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"github.com/otpki/otpki/internal/services/issuance/tasks"
	"github.com/otpki/otpki/pkg/asynqwrap"
	"github.com/otpki/otpki/pkg/sdk/auth"
	"github.com/otpki/otpki/plugins/certificateauthority/x509"
	x509PB "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

// EnqueueDue checks existing CAs as well as CAs created or updated since the last check.
func EnqueueDue(ctx context.Context, client asynqwrap.Client, store certificateauthority.Store) error {
	ctx = auth.OverrideUserPrincipal(ctx, tasks.CRLGenServicePrincipal)
	request := &queryPB.PaginationRequest{PageSize: 100, WithoutCount: true}
	var errs error
	for {
		authorities, page, err := store.GetCertificateAuthorityList(ctx, request)
		if err != nil {
			return errors.Join(errs, err)
		}
		for _, ca := range authorities {
			if err := enqueueDueForCA(ctx, client, store, ca); err != nil {
				errs = errors.Join(errs, fmt.Errorf("checking CRLs for CA %s: %w", ca.GetId(), err))
			}
		}
		request.PageToken = page.GetNextPageToken()
		if request.PageToken == "" {
			return errs
		}
	}
}

func enqueueDueForCA(ctx context.Context, client asynqwrap.Client, store certificateauthority.Store, ca *caPB.CertificateAuthority) error {
	kind, err := dueTask(ctx, store, ca)
	if err != nil || kind == noTask {
		return err
	}
	var msg proto.Message = &taskPB.CrlGenTask{CaId: ca.GetId()}
	if kind == deltaTask {
		msg = &taskPB.DeltaCrlGenTask{CaId: ca.GetId()}
	}
	payload, err := protojson.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = client.EnqueueContext(ctx, asynq.NewTask(kind.String(), payload,
		asynq.Queue(tasks.IssuanceQueue),
		asynq.Unique(10*time.Minute),
		asynq.Retention(24*time.Hour),
	))
	if errors.Is(err, asynq.ErrDuplicateTask) {
		return nil
	}
	return err
}

func crlSchedule(ca *caPB.CertificateAuthority) (time.Duration, time.Duration, *durationpb.Duration, error) {
	if ca.GetStatus() != caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE ||
		ca.GetProviderId() != x509.ID.String() || ca.GetProviderConfig() == nil {
		return 0, 0, nil, nil
	}
	var config x509PB.AuthorityConfig
	if err := ca.GetProviderConfig().UnmarshalTo(&config); err != nil {
		return 0, 0, nil, err
	}
	return config.GetCrlValidityPeriod().AsDuration(), config.GetDeltaCrlValidityPeriod().AsDuration(), config.GetCrlOverlapPeriod(), nil
}
