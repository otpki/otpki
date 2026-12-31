package common

import (
	"bytes"
	"crypto"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/otpki/otpki-pkg/helpers"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	kscPB "github.com/otpki/otpki/gen/otpki/common/core/key_storage_config/v1"
	keyServicePB "github.com/otpki/otpki/gen/otpki/public/issuance/key/v1"
	keyStorageConfigPB "github.com/otpki/otpki/gen/otpki/public/issuance/key_storage_config/v1"
	softdbkmsv1 "github.com/otpki/otpki/plugins/keydriver/softdbkms/gen/otpki/public/plugin/key_driver/softdbkms/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/otpki/otpki/test/tools"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
)

func GetKey(t *testing.T, client *api.Client, keyID uuid.UUID) *keyServicePB.GetKeyResponse {
	t.Helper()
	resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/keys/%s", keyID))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*keyServicePB.GetKeyResponse](t, data)
}

func GetKeyConfig(t *testing.T, client *api.Client, keyConfigID uuid.UUID) *keyStorageConfigPB.GetKeyStorageConfigResponse {
	t.Helper()
	resp, data := client.Get(t, fmt.Sprintf("/v1/issuance/key-storage-configs/%s", keyConfigID))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*keyStorageConfigPB.GetKeyStorageConfigResponse](t, data)
}

func KeyCreate(t *testing.T, client *api.Client, keyType keyPB.KeyType) uuid.UUID {
	t.Helper()
	pbConfigResp := KeyConfigCreateSimple(t, client)

	testKeyUUID, err := uuid.NewUUID()
	tools.FatalIf(t, err)
	req := keyServicePB.CreateKeyRequest{
		Key: &keyPB.Key{
			Name:               "test-key-" + testKeyUUID.String()[:6],
			KeyType:            keyType,
			KeyStorageConfigId: pbConfigResp.Id,
			KeyDriverType:      "softdbkms",
		},
	}

	jsonReq, err := protojson.Marshal(req.Key)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/keys", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*keyServicePB.CreateKeyResponse](t, data)
	return pbResp.GetIdUUID()
}

func KeyCreateSimple(t *testing.T, client *api.Client, keyStoreID string, keyType keyPB.KeyType) *keyServicePB.CreateKeyResponse {
	t.Helper()
	req := keyServicePB.CreateKeyRequest{
		Key: &keyPB.Key{
			Name:               "test-key-" + uuid.NewString()[:8],
			KeyType:            keyType,
			KeyStorageConfigId: keyStoreID,
		},
	}
	jsonReq, err := protojson.Marshal(req.Key)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/keys", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*keyServicePB.CreateKeyResponse](t, data)
}

// KeyCreateSimpleOrUnsupported attempts to create a key and returns the
// response. If the server rejects the key type, it returns nil so callers can
// skip key types the active key driver does not support.
func KeyCreateSimpleOrUnsupported(t *testing.T, client *api.Client, keyStoreID string, keyType keyPB.KeyType) (*keyServicePB.CreateKeyResponse, bool) {
	t.Helper()
	req := keyServicePB.CreateKeyRequest{
		Key: &keyPB.Key{
			Name:               "test-key-" + uuid.NewString()[:8],
			KeyType:            keyType,
			KeyStorageConfigId: keyStoreID,
		},
	}
	jsonReq, err := protojson.Marshal(req.Key)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/keys", bytes.NewBuffer(jsonReq))
	if resp.StatusCode != http.StatusOK {
		t.Logf("key type %s not supported by active driver (status %d): %s", keyType, resp.StatusCode, string(data))
		return nil, false
	}
	return UnmarshalAnyProto[*keyServicePB.CreateKeyResponse](t, data), true
}

func KeyDelete(t *testing.T, client *api.Client, keyID uuid.UUID) {
	t.Helper()
	deleteItem(t, client, "/v1/issuance/keys/", keyID)
}

func KeyImport(t *testing.T, client *api.Client, keyType keyPB.KeyType, keyStorageConfigID uuid.UUID, pk crypto.PrivateKey) uuid.UUID {
	t.Helper()
	k, err := helpers.MarshalPrivateKey(pk)
	tools.FatalIf(t, err)
	importPluginReqAny, err := anypb.New(&softdbkmsv1.ImportKeyPluginRequest{KeyDataBytes: k})
	tools.FatalIf(t, err)
	req := keyServicePB.CreateKeyRequest{
		Key: &keyPB.Key{
			Name:               "imported-key-" + uuid.NewString()[:6],
			KeyType:            keyType,
			KeyStorageConfigId: keyStorageConfigID.String(),
			KeyConfigData:      importPluginReqAny,
			KeyDriverType:      "softdbkms",
		},
	}
	jsonReq, err := protojson.Marshal(req.Key)
	tools.FatalIf(t, err)
	resp, data := client.Post(t, "/v1/issuance/keys", bytes.NewBuffer(jsonReq))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*keyServicePB.CreateKeyResponse](t, data)
	return pbResp.GetIdUUID()
}

func KeyConfigCreateSimple(t *testing.T, client *api.Client) *keyStorageConfigPB.CreateKeyStorageConfigResponse {
	t.Helper()
	configReq := keyStorageConfigPB.CreateKeyStorageConfigRequest{
		Config: &kscPB.KeyStorageConfig{
			Name:          "SoftDBKMS",
			KeyDriverType: "softdbkms",
		},
	}
	jsonConfigReq, err := protojson.Marshal(configReq.Config)
	tools.FatalIf(t, err)
	configResp, configData := client.Post(t, "/v1/issuance/key-storage-configs", bytes.NewBuffer(jsonConfigReq))
	api.CheckResponse(t, configResp, configData, 200)
	return UnmarshalAnyProto[*keyStorageConfigPB.CreateKeyStorageConfigResponse](t, configData)
}
