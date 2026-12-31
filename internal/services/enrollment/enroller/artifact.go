package enroller

import (
	"crypto/sha256"
	"fmt"

	capb "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	"google.golang.org/protobuf/proto"
)

func ArtifactDigest(artifact *capb.CertificateAuthorityArtifact) ([32]byte, error) {
	if artifact == nil || artifact.Format == "" || len(artifact.Data) == 0 {
		return [32]byte{}, fmt.Errorf("nonempty request artifact is required")
	}
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(artifact)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}
