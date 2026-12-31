package workitem

import (
	"encoding/json"
	"fmt"
)

// UnmarshalApprovalPayload decodes a matching JSON approval payload. Valid
// payloads for another handler are skipped before decoding handler-specific
// fields. Invalid JSON is an error because its owner cannot be determined safely.
func UnmarshalApprovalPayload(data []byte, kind string, target any) (bool, error) {
	var envelope struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return true, fmt.Errorf("decoding approval payload kind: %w", err)
	}
	if envelope.Kind != kind {
		return false, nil
	}
	if err := json.Unmarshal(data, target); err != nil {
		return true, fmt.Errorf("decoding %s approval payload: %w", kind, err)
	}
	return true, nil
}
