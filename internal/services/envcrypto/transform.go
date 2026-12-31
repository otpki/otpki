package envcrypto

import (
	"context"

	"github.com/otpki/otpki-pkg/oopsie"
)

type Field[T any] struct {
	Get        func(*T) []byte
	Set        func(*T, []byte)
	ErrContext string
}

func transformField[T any](ctx context.Context, model *T, svc Service, get func(*T) []byte, set func(*T, []byte), transform func(context.Context, []byte, Service, string) ([]byte, error), errContext string) error {
	data := get(model)
	out, err := transform(ctx, data, svc, errContext)
	if err != nil {
		return err
	}
	set(model, out)
	return nil
}

// EncryptBytes encrypts bytes at rest using envcrypto.
func EncryptBytes(ctx context.Context, data []byte, svc Service, errContext string) ([]byte, error) {
	if svc == nil {
		return nil, ErrEnvCryptoNotConfigured.Errorf(ctx, "environment encryption is not configured for %s", errContext)
	}

	ciphertext, err := svc.EncryptWithEnvironmentToken(ctx, data)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "encrypting %s", errContext)
	}
	return ciphertext, nil
}

// DecryptBytes decrypts bytes at rest using envcrypto.
func DecryptBytes(ctx context.Context, data []byte, svc Service, errContext string) ([]byte, error) {
	if svc == nil {
		return nil, ErrEnvCryptoNotConfigured.Errorf(ctx, "environment encryption is not configured for %s", errContext)
	}

	plaintext, err := svc.DecryptWithEnvironmentToken(ctx, data)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "decrypting %s", errContext)
	}
	return plaintext, nil
}

func EncryptField[T any](ctx context.Context, model *T, svc Service, get func(*T) []byte, set func(*T, []byte), errContext string) error {
	return transformField(ctx, model, svc, get, set, EncryptBytes, errContext)
}

func DecryptField[T any](ctx context.Context, model *T, svc Service, get func(*T) []byte, set func(*T, []byte), errContext string) error {
	return transformField(ctx, model, svc, get, set, DecryptBytes, errContext)
}

func EncryptFields[T any](ctx context.Context, model *T, svc Service, fields []Field[T]) error {
	for _, field := range fields {
		if err := EncryptField(ctx, model, svc, field.Get, field.Set, field.ErrContext); err != nil {
			return err
		}
	}
	return nil
}

func DecryptFields[T any](ctx context.Context, model *T, svc Service, fields []Field[T]) error {
	for _, field := range fields {
		if err := DecryptField(ctx, model, svc, field.Get, field.Set, field.ErrContext); err != nil {
			return err
		}
	}
	return nil
}
