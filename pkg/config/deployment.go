package config

import "github.com/otpki/otpki/pkg/tenancy"

func (c Config) TenantPolicy() tenancy.Policy {
	return tenancy.Policy{}
}

func (c Config) SessionKey() ([]byte, error) {
	scope := "standalone"
	return c.Crypto.Key(scope, "session")
}
