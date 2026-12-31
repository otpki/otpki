package workitem_test

import (
	"testing"

	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/workitem"
	enrollerlocal "github.com/otpki/otpki/internal/services/enrollment/enroller/local"
	calocal "github.com/otpki/otpki/internal/services/issuance/certificateauthority/local"
	eelocal "github.com/otpki/otpki/internal/services/issuance/endentity/local"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestApprovalHandlersReturnPayloadErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler workitem.Handler
		invalid string
	}{
		{"enrollment", (&enrollerlocal.Service{}).WorkItemHandler(), `{"kind":"otpki.enrollment.v1","enrollment":"!"}`},
		{"certificate authority", (&calocal.Service{}).WorkItemHandler(), `{"kind":"otpki.certificate_authority.v1","revoked_at":"invalid"}`},
		{"end entity revocation", (&eelocal.Service{}).WorkItemHandler(), `{"kind":"otpki.end_entity.revocation.v1","revocation_reason":42}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, data := range []string{`{"kind":`, tc.invalid} {
				pending, err := workitem.NewPendingData(t.Context(), wrapperspb.Bytes([]byte(data)))
				require.NoError(t, err)
				item := &authPB.WorkItem{ResourceId: uuid.NewString(), PendingData: pending}
				// No service dependencies are configured: decoding must return the
				// error before an action runs. The work-item store uses this error
				// to mark the item FAILED and retain its failure reason.
				require.Error(t, tc.handler.OnWorkItemApproved(t.Context(), item))
			}

			pending, err := workitem.NewPendingData(t.Context(), wrapperspb.Bytes([]byte(`{"kind":"other.v1","revoked_at":"invalid","enrollment":"!"}`)))
			require.NoError(t, err)
			item := &authPB.WorkItem{ResourceId: uuid.NewString(), PendingData: pending}
			require.NoError(t, tc.handler.OnWorkItemApproved(t.Context(), item))
		})
	}
}
