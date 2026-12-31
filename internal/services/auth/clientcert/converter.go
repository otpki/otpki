package clientcert

import (
	"encoding/pem"

	"github.com/otpki/iogo/crypto/x509"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ModelToProto(model *sqlDB.ClientCertIssuer) (*authPB.ClientCertificateIssuer, error) {
	out := &authPB.ClientCertificateIssuer{
		Id:        model.ID.String(),
		Name:      model.Name,
		KeyId:     model.KeyID.String(),
		CreatedAt: timestamppb.New(model.CreatedAt.Time),
		UpdatedAt: timestamppb.New(model.UpdatedAt.Time),
	}
	if len(model.Certificate) > 0 {
		cert, err := x509.ParseCertificate(model.Certificate)
		if err != nil {
			return nil, err
		}
		out.CertificatePem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		out.NotAfter = timestamppb.New(cert.NotAfter)
	}
	return out, nil
}
