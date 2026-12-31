package resource

import (
	"context"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
)

type Store interface {
	GetAllResources(ctx context.Context) []*authPB.ResourceActions
}
