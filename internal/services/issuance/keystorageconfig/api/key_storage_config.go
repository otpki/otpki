package api

import (
	"context"

	keyStorageConfigPB "github.com/otpki/otpki/gen/otpki/public/issuance/key_storage_config/v1"
	keyStorageConfigPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/key_storage_config/v1/key_storage_configv1connect"
	pluginPB "github.com/otpki/otpki/gen/otpki/public/plugin/key_driver/v1"
	"github.com/otpki/otpki/internal/services/issuance/keystorageconfig"
)

type ServiceHandler struct {
	keyStorageConfigPBConnect.UnimplementedKeyStorageConfigServiceHandler
	keyStorageConfigStore   keystorageconfig.Store
	keyStorageConfigService keystorageconfig.Service
}

func NewServiceHandler(keyStorageConfigStore keystorageconfig.Store, keyStorageConfigService keystorageconfig.Service) *ServiceHandler {
	return &ServiceHandler{keyStorageConfigStore: keyStorageConfigStore, keyStorageConfigService: keyStorageConfigService}
}

func (s *ServiceHandler) GetKeyStorageConfig(ctx context.Context, req *keyStorageConfigPB.GetKeyStorageConfigRequest) (*keyStorageConfigPB.GetKeyStorageConfigResponse, error) {
	config, err := s.keyStorageConfigStore.GetKeyStorageConfig(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	if config != nil {
		config.PluginData = nil
	}
	return &keyStorageConfigPB.GetKeyStorageConfigResponse{
		Config: config,
	}, nil
}

func (s *ServiceHandler) GetKeyStorageConfigList(ctx context.Context, req *keyStorageConfigPB.GetKeyStorageConfigListRequest) (*keyStorageConfigPB.GetKeyStorageConfigListResponse, error) {
	data, meta, err := s.keyStorageConfigStore.GetKeyStorageConfigList(ctx, req.Pagination)
	if err != nil {
		return nil, err
	}
	for i := range data {
		if data[i] != nil {
			data[i].PluginData = nil
		}
	}
	return &keyStorageConfigPB.GetKeyStorageConfigListResponse{
		Data:       data,
		Pagination: meta,
	}, nil
}

func (s *ServiceHandler) CreateKeyStorageConfig(ctx context.Context, req *keyStorageConfigPB.CreateKeyStorageConfigRequest) (*keyStorageConfigPB.CreateKeyStorageConfigResponse, error) {
	if req.Config != nil {
		req.Config.PluginData = nil
	}
	id, err := s.keyStorageConfigService.CreateKeyStorageConfig(ctx, req.Config)
	if err != nil {
		return nil, err
	}
	return &keyStorageConfigPB.CreateKeyStorageConfigResponse{Id: id.String()}, nil
}

func (s *ServiceHandler) UpdateKeyStorageConfig(ctx context.Context, req *keyStorageConfigPB.UpdateKeyStorageConfigRequest) (*keyStorageConfigPB.UpdateKeyStorageConfigResponse, error) {
	if req.Config != nil {
		req.Config.PluginData = nil
	}
	err := s.keyStorageConfigStore.UpdateKeyStorageConfig(ctx, req.Config, req.UpdateMask)
	if err != nil {
		return nil, err
	}
	return &keyStorageConfigPB.UpdateKeyStorageConfigResponse{}, nil
}

func (s *ServiceHandler) DeleteKeyStorageConfig(ctx context.Context, req *keyStorageConfigPB.DeleteKeyStorageConfigRequest) (*keyStorageConfigPB.DeleteKeyStorageConfigResponse, error) {
	err := s.keyStorageConfigStore.DeleteKeyStorageConfig(ctx, req.GetIdUUID())
	if err != nil {
		return nil, err
	}
	return &keyStorageConfigPB.DeleteKeyStorageConfigResponse{}, nil
}

func (s *ServiceHandler) SendKeyDriverMessage(ctx context.Context, req *keyStorageConfigPB.SendKeyDriverMessageRequest) (*keyStorageConfigPB.SendKeyDriverMessageResponse, error) {
	resp, err := s.keyStorageConfigService.SendKeyDriverMessage(ctx, &pluginPB.KeyDriverMessage{
		KeyStorageConfigId: req.KeyStorageConfigId,
		Message:            req.DriverMessage,
		Config:             req.InlineConfig,
	})
	if err != nil {
		return nil, err
	}
	return &keyStorageConfigPB.SendKeyDriverMessageResponse{
		Response: resp,
	}, nil
}

func (s *ServiceHandler) ActivateKeyStorageConfig(ctx context.Context, req *keyStorageConfigPB.ActivateKeyStorageConfigRequest) (*keyStorageConfigPB.ActivateKeyStorageConfigResponse, error) {
	err := s.keyStorageConfigService.ActivateKeyStorageConfig(ctx, req.Activation)
	if err != nil {
		return nil, err
	}
	return &keyStorageConfigPB.ActivateKeyStorageConfigResponse{}, nil
}

func (s *ServiceHandler) DeactivateKeyStorageConfig(ctx context.Context, req *keyStorageConfigPB.DeactivateKeyStorageConfigRequest) (*keyStorageConfigPB.DeactivateKeyStorageConfigResponse, error) {
	err := s.keyStorageConfigService.DeactivateKeyStorageConfig(ctx, req.GetKeyStorageConfigIdUUID())
	if err != nil {
		return nil, err
	}
	return &keyStorageConfigPB.DeactivateKeyStorageConfigResponse{}, nil
}
