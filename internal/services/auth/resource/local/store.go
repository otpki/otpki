package local

import (
	"context"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	"github.com/otpki/otpki/internal/services/auth/permissioncatalog"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
)

type Store struct {
	resources []*authPB.ResourceActions
}

func NewStore(registry *compiletime.Registry) (*Store, error) {
	catalog, err := permissioncatalog.New(registry)
	if err != nil {
		return nil, err
	}
	return &Store{resources: catalog.Resources()}, nil
}

func (s *Store) GetAllResources(_ context.Context) []*authPB.ResourceActions {
	return s.resources
}
