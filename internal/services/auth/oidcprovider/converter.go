package oidcprovider

import (
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	sqlDB "github.com/otpki/otpki/internal/database/db"
	"google.golang.org/protobuf/types/known/durationpb"
)

func ModelToProto(providerModel *sqlDB.OidcProvider) (*authPB.OIDCProvider, error) {
	native := &authPB.OIDCProviderNative{
		Id:                     providerModel.ID,
		Name:                   providerModel.Name,
		ClientId:               providerModel.ClientID,
		ClientSecret:           providerModel.ClientSecret,
		IssuerUrl:              providerModel.IssuerUrl,
		BackchannelUrl:         providerModel.BackchannelUrl,
		RedirectUrl:            providerModel.RedirectUrl,
		PostLogoutUrl:          providerModel.PostLogoutUrl,
		Scopes:                 providerModel.Scopes,
		MaxSkew:                durationpb.New(providerModel.MaxSkew),
		SessionMaxInactive:     durationpb.New(providerModel.SessionMaxInactive),
		SessionMaxLength:       durationpb.New(providerModel.SessionMaxLength),
		CreateUnknownUsers:     providerModel.CreateUnknownUsers,
		CreateUnknownRoles:     providerModel.CreateUnknownRoles,
		X509DirectGrantEnabled: providerModel.X509DirectGrantEnabled,
		X509CertForwardHeader:  providerModel.X509CertForwardHeader,
		CreatedAt:              providerModel.CreatedAt.Time,
		UpdatedAt:              providerModel.UpdatedAt.Time,
	}
	return native.ToProto()
}

func ProtoToModel(providerProto *authPB.OIDCProvider) (*sqlDB.OidcProvider, error) {
	return &sqlDB.OidcProvider{
		ID:                     providerProto.GetIdUUID(),
		Name:                   providerProto.Name,
		ClientID:               providerProto.ClientId,
		ClientSecret:           providerProto.ClientSecret,
		IssuerUrl:              providerProto.IssuerUrl,
		BackchannelUrl:         providerProto.BackchannelUrl,
		RedirectUrl:            providerProto.RedirectUrl,
		PostLogoutUrl:          providerProto.PostLogoutUrl,
		Scopes:                 providerProto.Scopes,
		MaxSkew:                providerProto.MaxSkew.AsDuration(),
		SessionMaxInactive:     providerProto.SessionMaxInactive.AsDuration(),
		SessionMaxLength:       providerProto.SessionMaxLength.AsDuration(),
		CreateUnknownUsers:     providerProto.CreateUnknownUsers,
		CreateUnknownRoles:     providerProto.CreateUnknownRoles,
		X509DirectGrantEnabled: providerProto.X509DirectGrantEnabled,
		X509CertForwardHeader:  providerProto.X509CertForwardHeader,
	}, nil
}
