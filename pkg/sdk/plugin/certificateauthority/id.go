package certificateauthority

import "github.com/otpki/otpki/pkg/sdk/plugin/internal/identifier"

// ID is the stable, wire-visible identifier of a compiled-in certificate
// authority provider. It deliberately is not a protobuf enum: adding a CA
// family must not require a core schema change.
type ID string

func ParseID(value string) (ID, error) {
	parsed, err := identifier.Parse(value, "certificate authority provider")
	if err != nil {
		return "", err
	}
	return ID(parsed), nil
}

func (id ID) String() string { return string(id) }

func (id ID) Validate() error {
	_, err := ParseID(string(id))
	return err
}
