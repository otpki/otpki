package cmc

import (
	"errors"
	"fmt"

	"github.com/otpki/otpki-pkg/oopsie"
)

var cmcErr = oopsie.In("issuance.certificate_authority.x509.cmc")

// StatusError is returned when CMC processing fails in a way that maps to a
// CMCStatus/CMCFailInfo pair. Protocol layers (WSTEP, EST) should translate it
// into a statusInfo control on a Full PKI Response rather than surfacing the
// raw error.
type StatusError struct {
	Status   CMCStatus
	FailInfo CMCFailInfo
	// BodyList identifies the request/control body parts the status applies
	// to. When empty, the whole request is implied.
	BodyList []BodyPartID
	// PendInfo carries the pending token and suggested return time when
	// Status is StatusPending.
	PendInfo *PendInfo
	// Controls carries response controls to emit alongside the status, such
	// as a cmcEncryptedPOP challenge when Status is StatusPOPRequired.
	Controls []TaggedAttribute
	Message  string
	Err      error
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("cmc: %s", e.Status)
	if e.Status == StatusFailed {
		msg += fmt.Sprintf("/%s", e.FailInfo)
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *StatusError) Unwrap() error { return e.Err }

// AsStatusError unwraps err to the first *StatusError in the chain, if any.
func AsStatusError(err error) (*StatusError, bool) {
	if se, ok := errors.AsType[*StatusError](err); ok {
		return se, true
	}
	return nil, false
}

func errInvalid(msg string, err error) error {
	return cmcErr.Base().Wrapf(&StatusError{
		Status:   StatusFailed,
		FailInfo: FailBadRequest,
		Message:  msg,
		Err:      err,
	}, "invalid CMC message")
}

func errInvalidf(format string, args ...any) error {
	return cmcErr.Base().Wrapf(&StatusError{
		Status:   StatusFailed,
		FailInfo: FailBadRequest,
		Message:  fmt.Sprintf(format, args...),
	}, "invalid CMC message")
}
