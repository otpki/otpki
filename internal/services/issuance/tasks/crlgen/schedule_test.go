package crlgen

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	caPB "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	crlPB "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	taskPB "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	x509PB "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type crlStore struct {
	certificateauthority.Store
	lists []*crlPB.RevocationList
}

func (s crlStore) GetCurrentRevocationLists(context.Context, uuid.UUID) ([]*crlPB.RevocationList, error) {
	return s.lists, nil
}

func TestDueTask(t *testing.T) {
	t.Parallel()
	now := helpers.Now()
	base := &crlPB.RevocationList{NextUpdate: timestamppb.New(now.Add(25 * time.Minute))}
	expiringBase := &crlPB.RevocationList{PartitionIdentifier: "other", NextUpdate: timestamppb.New(now.Add(5 * time.Minute))}
	delta := &crlPB.RevocationList{IsDelta: true, NextUpdate: timestamppb.New(now.Add(15 * time.Minute))}
	expiringDelta := &crlPB.RevocationList{IsDelta: true, NextUpdate: timestamppb.New(now.Add(2 * time.Minute))}
	shortDelta := &crlPB.RevocationList{
		IsDelta: true, ThisUpdate: timestamppb.New(now.Add(-time.Minute)),
		NextUpdate: timestamppb.New(now.Add(7 * time.Minute)),
	}

	for _, tc := range []struct {
		name        string
		basePeriod  time.Duration
		deltaPeriod time.Duration
		overlap     *durationpb.Duration
		inactive    bool
		lists       []*crlPB.RevocationList
		want        taskPB.TaskType
	}{
		{name: "base disabled", deltaPeriod: 20 * time.Minute, want: noTask},
		{name: "inactive CA", basePeriod: time.Hour, inactive: true, want: noTask},
		{name: "initial base before delta", basePeriod: time.Hour, deltaPeriod: 20 * time.Minute, want: baseTask},
		{name: "base partition expiring", basePeriod: time.Hour, lists: []*crlPB.RevocationList{expiringBase, base}, want: baseTask},
		{name: "configured overlap", basePeriod: time.Hour, overlap: durationpb.New(40 * time.Minute), lists: []*crlPB.RevocationList{base}, want: baseTask},
		{name: "explicitly no overlap", basePeriod: time.Hour, overlap: durationpb.New(0), lists: []*crlPB.RevocationList{expiringBase}, want: noTask},
		{name: "delta disabled", basePeriod: time.Hour, lists: []*crlPB.RevocationList{base}, want: noTask},
		{name: "initial delta", basePeriod: time.Hour, deltaPeriod: 20 * time.Minute, lists: []*crlPB.RevocationList{base}, want: deltaTask},
		{name: "delta expiring", basePeriod: time.Hour, deltaPeriod: 20 * time.Minute, lists: []*crlPB.RevocationList{expiringDelta, base}, want: deltaTask},
		{name: "both lists current", basePeriod: time.Hour, deltaPeriod: 20 * time.Minute, lists: []*crlPB.RevocationList{delta, base}, want: noTask},
		{name: "short delta still current", basePeriod: time.Hour, deltaPeriod: 8 * time.Minute, lists: []*crlPB.RevocationList{shortDelta, base}, want: noTask},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &x509PB.AuthorityConfig{CrlOverlapPeriod: tc.overlap}
			if tc.basePeriod > 0 {
				config.CrlValidityPeriod = durationpb.New(tc.basePeriod)
			}
			if tc.deltaPeriod > 0 {
				config.DeltaCrlValidityPeriod = durationpb.New(tc.deltaPeriod)
			}
			packed, err := anypb.New(config)
			require.NoError(t, err)
			ca := &caPB.CertificateAuthority{
				Id: uuid.NewString(), ProviderId: "x509", ProviderConfig: packed,
				Status: caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_ACTIVE,
			}
			if tc.inactive {
				ca.Status = caPB.CertificateAuthorityStatus_CERTIFICATE_AUTHORITY_STATUS_OFFLINE
			}

			kind, err := dueTask(t.Context(), crlStore{lists: tc.lists}, ca)
			require.NoError(t, err)
			require.Equal(t, tc.want, kind)
		})
	}
}
