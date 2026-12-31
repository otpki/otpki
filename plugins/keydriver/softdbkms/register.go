package softdbkms

import (
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/otpki/otpki/pkg/sdk/plugin/keydriver"
	"github.com/samber/oops"
)

const ID keydriver.ID = "softdbkms"

func Register(registry *compiletime.Registry) error {
	driver, err := NewPlugin()
	if err != nil {
		return oops.Errorf("create SoftDBKMS key driver: %w", err)
	}
	return registry.RegisterKeyDriver(ID, driver)
}
