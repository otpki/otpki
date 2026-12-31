package tasks

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"

	taskv1 "github.com/otpki/otpki/gen/otpki/common/core/task/v1"
)

const defaultQueueName = "default"

// GenerateTaskKey creates a deterministic task ID from task type and payload.
func GenerateTaskKey(taskType taskv1.TaskType, taskPayload []byte) (string, error) {
	hasher := sha256.New()
	prefix := []byte(taskType.String() + ":")
	if _, err := hasher.Write(prefix); err != nil {
		return "", err
	}
	if _, err := hasher.Write(taskPayload); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil)), nil
}

func QueueName(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return defaultQueueName
	}
	return defaultQueueName + ":" + prefix
}

var (
	// IssuanceQueue is drained by issuance-service workers (crlgen,
	// publish, password expiry)
	IssuanceQueue = QueueName("issuance-tasks")
	// EnrollmentQueue is drained by enrollment-service workers (MSAE AD
	// certificate-template inquiry). the task store can be shared across
	// instance types, so the queue name is the isolation boundary.
	// issuance workers never pick up jobs whose traffic must originate
	// from ES, and vice versa
	EnrollmentQueue = QueueName("enrollment-tasks")
)
