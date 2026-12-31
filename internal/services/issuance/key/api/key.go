package api

import (
	"context"

	keyPB "github.com/otpki/otpki/gen/otpki/public/issuance/key/v1"
	keyPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/key/v1/keyv1connect"
	"github.com/otpki/otpki/internal/services/issuance/key"
	"github.com/otpki/otpki/pkg/localhelpers"
)

type ServiceHandler struct {
	keyPBConnect.UnimplementedKeyServiceHandler
	keyService key.Service
	keyStore   key.Store
}

func NewServiceHandler(keyService key.Service, keyStore key.Store) *ServiceHandler {
	return &ServiceHandler{keyService: keyService, keyStore: keyStore}
}

func (s *ServiceHandler) CreateKey(ctx context.Context, req *keyPB.CreateKeyRequest) (*keyPB.CreateKeyResponse, error) {
	keyData, err := s.keyService.CreateKey(ctx, req.Key)
	if err != nil {
		return nil, err
	}
	return &keyPB.CreateKeyResponse{Id: keyData.String()}, nil
}

func (s *ServiceHandler) GetKey(ctx context.Context, req *keyPB.GetKeyRequest) (*keyPB.GetKeyResponse, error) {
	keyPb, err := s.keyStore.GetKeyModel(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}

	return &keyPB.GetKeyResponse{
		Key: keyPb,
	}, nil
}

func (s *ServiceHandler) GetKeyList(ctx context.Context, req *keyPB.GetKeyListRequest) (*keyPB.GetKeyListResponse, error) {
	data, meta, err := s.keyStore.GetKeyList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}

	return &keyPB.GetKeyListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandler) DeleteKey(ctx context.Context, req *keyPB.DeleteKeyRequest) (*keyPB.DeleteKeyResponse, error) {
	if err := s.keyService.DeleteKey(ctx, req.GetIdUUID()); err != nil {
		return nil, err
	}
	return &keyPB.DeleteKeyResponse{}, nil
}

func (s *ServiceHandler) GetPQKeyTypes(_ context.Context, _ *keyPB.GetPQKeyTypesRequest) (*keyPB.GetPQKeyTypesResponse, error) {
	return &keyPB.GetPQKeyTypesResponse{
		Data: localhelpers.PQTypes,
	}, nil
}
