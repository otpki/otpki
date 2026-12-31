package x509

import (
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
)

func unmarshalAuthorityConfig(packed *anypb.Any) (*x509v1.AuthorityConfig, error) {
	cfg := &x509v1.AuthorityConfig{}
	if packed == nil {
		return cfg, nil
	}
	if err := packed.UnmarshalTo(cfg); err != nil {
		return nil, x509Err.Base().Wrapf(err, "x509 authority config")
	}
	return cfg, nil
}

func unmarshalCertificateProfileConfig(packed *anypb.Any) (*x509v1.CertificateProfileConfig, error) {
	cfg := &x509v1.CertificateProfileConfig{}
	if packed == nil {
		return cfg, nil
	}
	if err := packed.UnmarshalTo(cfg); err != nil {
		return nil, x509Err.Base().Wrapf(err, "x509 certificate profile config")
	}
	return cfg, nil
}

func unmarshalEndEntityProfileConfig(packed *anypb.Any) (*x509v1.EndEntityProfileConfig, error) {
	cfg := &x509v1.EndEntityProfileConfig{}
	if packed == nil {
		return cfg, nil
	}
	if err := packed.UnmarshalTo(cfg); err != nil {
		return nil, x509Err.Base().Wrapf(err, "x509 end entity profile config")
	}
	return cfg, nil
}

func unmarshalEndEntityConfig(packed *anypb.Any) (*x509v1.EndEntityConfig, error) {
	cfg := &x509v1.EndEntityConfig{}
	if packed == nil {
		return cfg, nil
	}
	if err := packed.UnmarshalTo(cfg); err != nil {
		return nil, x509Err.Base().Wrapf(err, "x509 end entity config")
	}
	return cfg, nil
}
