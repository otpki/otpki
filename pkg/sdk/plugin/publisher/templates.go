package plugins

import (
	"github.com/otpki/otpki-pkg/tmpl"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	revocationlistv1 "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
)

const templateTimeFormat = "20060102150405"

type CertTemplateData struct {
	CN, DN, IssuerCN, IssuerDN, Serial, NotAfter, NotBefore string
}

func TemplateDataFromCert(certificate *certificatev1.Certificate) *CertTemplateData {
	data := &CertTemplateData{
		CN:       certificate.GetDisplayName(),
		DN:       certificate.GetSubjectDisplay(),
		IssuerCN: certificate.GetIssuerDisplay(),
		IssuerDN: certificate.GetIssuerDisplay(),
		Serial:   certificate.GetSerialDisplay(),
	}
	if certificate.GetNotAfter() != nil {
		data.NotAfter = certificate.GetNotAfter().AsTime().Format(templateTimeFormat)
	}
	if certificate.GetNotBefore() != nil {
		data.NotBefore = certificate.GetNotBefore().AsTime().Format(templateTimeFormat)
	}
	return data
}

type CRLTemplateData struct {
	IssuerCN, IssuerDN, Serial, NextUpdate, ThisUpdate string
}

func TemplateDataFromCRL(revocationList *revocationlistv1.RevocationList) *CRLTemplateData {
	data := &CRLTemplateData{
		IssuerCN: revocationList.GetCertificateAuthorityId(),
		IssuerDN: revocationList.GetCertificateAuthorityId(),
		Serial:   revocationList.GetNumber(),
	}
	if revocationList.GetNextUpdate() != nil {
		data.NextUpdate = revocationList.GetNextUpdate().AsTime().Format(templateTimeFormat)
	}
	if revocationList.GetThisUpdate() != nil {
		data.ThisUpdate = revocationList.GetThisUpdate().AsTime().Format(templateTimeFormat)
	}
	return data
}

func RenderTemplate(template string, data any) (string, error) {
	t, err := tmpl.New(template)
	if err != nil {
		return "", err
	}
	return t.Render(data)
}
