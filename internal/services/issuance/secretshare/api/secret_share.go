package api

import (
	"context"

	"github.com/otpki/otpki-pkg/helpers"
	"github.com/otpki/otpki-pkg/secretform"
	secretSharePB "github.com/otpki/otpki/gen/otpki/public/issuance/secret_share/v1"
	secretSharePBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/secret_share/v1/secret_sharev1connect"
)

type ServiceHandler struct {
	secretSharePBConnect.UnimplementedSecretShareServiceHandler
}

func NewServiceHandler() *ServiceHandler {
	return &ServiceHandler{}
}

func (s *ServiceHandler) CombineSecret(ctx context.Context, req *secretSharePB.CombineSecretRequest) (*secretSharePB.CombineSecretResponse, error) {
	secret, err := helpers.ShamirHexStringsToSecret(ctx, req.Shares)
	if err != nil {
		return nil, err
	}
	return &secretSharePB.CombineSecretResponse{
		Secret: secret,
	}, nil
}

func (s *ServiceHandler) SplitSecret(ctx context.Context, req *secretSharePB.SplitSecretRequest) (*secretSharePB.SplitSecretResponse, error) {
	shares, err := helpers.SecretToShamirHexStrings(ctx, req.Secret, req.Shares, req.Threshold)
	if err != nil {
		return nil, err
	}
	var formZip []byte
	if req.GenerateForms {
		formZip, err = secretform.GenerateZip(shares)
		if err != nil {
			return nil, err
		}
	}

	return &secretSharePB.SplitSecretResponse{
		Shares:  shares,
		FormZip: formZip,
	}, nil
}
