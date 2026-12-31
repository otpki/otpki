package keydriver

import (
	"github.com/otpki/otpki/pkg/sdk/plugin/internal/identifier"
)

// ID is the stable, wire-visible identifier for a compile-time key driver.
// It intentionally uses a string rather than a protobuf enum so independently
// developed plugins can add drivers without changing core schemas.
type ID string

func ParseID(value string) (ID, error) {
	parsed, err := identifier.Parse(value, "key driver")
	if err != nil {
		return "", err
	}
	return ID(parsed), nil
}

func (id ID) String() string {
	return string(id)
}

func (id ID) Validate() error {
	_, err := ParseID(string(id))
	return err
}
