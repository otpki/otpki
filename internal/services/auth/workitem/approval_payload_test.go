package workitem_test

import (
	"encoding/json"
	"testing"

	"github.com/otpki/otpki/internal/services/auth/workitem"
	"github.com/stretchr/testify/require"
)

func TestUnmarshalApprovalPayload(t *testing.T) {
	for _, tc := range []struct {
		name    string
		data    string
		handled bool
		wantErr bool
	}{
		{"matching", `{"kind":"test.v1","count":3}`, true, false},
		{"foreign fields", `{"kind":"other.v1","count":"not an integer"}`, false, false},
		{"missing kind", `{"count":3}`, false, false},
		{"null", `null`, false, false},
		{"malformed", `{"kind":"test.v1",`, true, true},
		{"malformed foreign", `{"kind":"other.v1",`, true, true},
		{"empty", ``, true, true},
		{"trailing JSON", `{"kind":"test.v1"}{}`, true, true},
		{"invalid kind", `{"kind":42}`, true, true},
		{"invalid fields", `{"kind":"test.v1","count":"not an integer"}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payload struct {
				Kind  string `json:"kind"`
				Count int    `json:"count"`
			}
			handled, err := workitem.UnmarshalApprovalPayload([]byte(tc.data), "test.v1", &payload)
			require.Equal(t, tc.handled, handled)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if handled {
				require.Equal(t, 3, payload.Count)
			} else {
				require.Empty(t, payload.Kind)
				require.Zero(t, payload.Count)
			}
		})
	}
}

func TestUnmarshalApprovalPayloadPreservesDecodeError(t *testing.T) {
	var payload any
	_, err := workitem.UnmarshalApprovalPayload([]byte(`{"kind":`), "test.v1", &payload)
	var syntaxErr *json.SyntaxError
	require.ErrorAs(t, err, &syntaxErr)
}
