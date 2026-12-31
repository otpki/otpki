package envcrypto

import "context"

type Service interface {
	DecryptWithEnvironmentToken(ctx context.Context, encryptedVal []byte) ([]byte, error)
	EncryptWithEnvironmentToken(ctx context.Context, data []byte) ([]byte, error)
}
