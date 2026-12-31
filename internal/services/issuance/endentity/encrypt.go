package endentity

import (
	"context"

	sqlDB "github.com/otpki/otpki/internal/database/db"
	"github.com/otpki/otpki/internal/services/envcrypto"
	"github.com/samber/oops"
)

func EncryptPassword(ctx context.Context, envCryptoSvc envcrypto.Service, model *sqlDB.EndEntity) error {
	if model == nil || len(model.PasswordClear) == 0 {
		return nil
	}
	ciphertext, err := envcrypto.EncryptBytes(ctx, model.PasswordClear, envCryptoSvc, "end entity password")
	if err != nil {
		return oops.In(ServiceName).Wrap(err)
	}
	model.PasswordClear = ciphertext
	return nil
}

func DecryptPassword(ctx context.Context, envCryptoSvc envcrypto.Service, model *sqlDB.EndEntity) error {
	if model == nil || len(model.PasswordClear) == 0 {
		return nil
	}
	plaintext, err := envcrypto.DecryptBytes(ctx, model.PasswordClear, envCryptoSvc, "end entity password")
	if err != nil {
		return oops.In(ServiceName).Wrap(err)
	}
	model.PasswordClear = plaintext
	return nil
}
