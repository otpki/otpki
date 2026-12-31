package key

import (
	"context"
	"crypto"
	"io"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	keyPB "github.com/otpki/otpki/gen/otpki/common/core/key/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

type Service interface {
	// @auth:resource=RESOURCE_KEY,action=ACTION_CREATE
	CreateKey(ctx context.Context, req *keyPB.Key) (uuid.UUID, error)
	// @auth:resource=RESOURCE_KEY,action=ACTION_CREATE
	ImportKey(ctx context.Context, req *keyPB.Key, format string, material []byte, password string) (uuid.UUID, error)
	// @auth:resource=RESOURCE_KEY,action=ACTION_READ,object_id=id
	GetKey(ctx context.Context, id uuid.UUID) (DataProvider, error)
	// @auth:resource=RESOURCE_KEY,action=ACTION_DELETE,object_id=id
	DeleteKey(ctx context.Context, id uuid.UUID) error
	// @auth:resource=RESOURCE_KEY_STORAGE_CONFIG,action=ACTION_DELETE
	DeleteKeyByConfigID(ctx context.Context, keyConfigID uuid.UUID) error
}

type Store interface {
	// @auth:resource=RESOURCE_KEY,action=ACTION_CREATE
	ImportKeys(ctx context.Context, page []*keyPB.Key, dryRun bool) (int64, error)
	// @auth:resource=RESOURCE_KEY,action=ACTION_READ,list_id=id
	// @cache:skip
	ExportKeys(ctx context.Context, query *queryPB.PaginationRequest) ([]*keyPB.Key, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_KEY,action=ACTION_READ,object_id=id
	// @cache:get key=id
	GetKeyModel(ctx context.Context, id uuid.UUID) (*keyPB.Key, error)

	// @auth:resource=RESOURCE_KEY,action=ACTION_READ
	// @cache:get key=name
	GetKeyModelByName(ctx context.Context, name string) (*keyPB.Key, error)

	// @auth:resource=RESOURCE_KEY,action=ACTION_READ,list_id=id
	// @cache:skip
	GetKeyList(ctx context.Context, query *queryPB.PaginationRequest) ([]*keyPB.Key, *queryPB.PaginationResponse, error)

	// @auth:resource=RESOURCE_KEY,action=ACTION_READ
	// @cache:get key=issuerKeyHashHex
	GetKeyByPublicKeyHash(ctx context.Context, issuerKeyHashHex string) ([]*keyPB.Key, error)
}

type DataProvider interface {
	ID() uuid.UUID
	Name() string
	Description() string
	KeyType() keyPB.KeyType
	KeyDriverType() string
	KeyStorageConfigID() uuid.UUID
	KeyConfigData() *anypb.Any
	PublicKeyPEM() string
	Public() crypto.PublicKey
	GetSigner() (crypto.MessageSigner, bool)
	GetDecrypter() (crypto.Decrypter, bool)
	Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
	SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error)
	Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error)
}
