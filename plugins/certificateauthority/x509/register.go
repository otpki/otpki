package x509

import (
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

const ID certificateauthority.ID = "x509"

func Register(registry *compiletime.Registry) error {
	provider, err := NewProvider()
	if err != nil {
		return x509Err.Base().Wrapf(err, "create X.509 certificate authority provider")
	}
	return registry.RegisterCertificateAuthority(ID, provider)
}
