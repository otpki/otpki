package x509

import (
	"context"
	"testing"

	"github.com/google/uuid"
	certificate_extensionv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_extension/v1"
	extended_key_usagev1 "github.com/otpki/otpki/gen/otpki/common/core/extended_key_usage/v1"
)

type fakeCertExtStore struct {
	extensions []*certificate_extensionv1.CustomCertificateExtension
}

func (f *fakeCertExtStore) GetCustomCertificateExtensions(ctx context.Context, ids []uuid.UUID) ([]*certificate_extensionv1.CustomCertificateExtension, error) {
	byID := make(map[string]*certificate_extensionv1.CustomCertificateExtension)
	for _, ext := range f.extensions {
		byID[ext.GetId()] = ext
	}
	var result []*certificate_extensionv1.CustomCertificateExtension
	for _, id := range ids {
		ext, ok := byID[id.String()]
		if !ok {
			return nil, x509Err.Errorf(ctx, "extension %s not found", id)
		}
		result = append(result, ext)
	}
	return result, nil
}

type fakeEKUStore struct {
	ekus []*extended_key_usagev1.CustomExtKeyUsage
}

func (f *fakeEKUStore) GetCustomExtendedKeyUsages(ctx context.Context, ids []uuid.UUID) ([]*extended_key_usagev1.CustomExtKeyUsage, error) {
	byID := make(map[string]*extended_key_usagev1.CustomExtKeyUsage)
	for _, eku := range f.ekus {
		byID[eku.GetId()] = eku
	}
	var result []*extended_key_usagev1.CustomExtKeyUsage
	for _, id := range ids {
		eku, ok := byID[id.String()]
		if !ok {
			return nil, x509Err.Errorf(ctx, "eku %s not found", id)
		}
		result = append(result, eku)
	}
	return result, nil
}

func TestResolveCertificateExtensions(t *testing.T) {
	id := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	store := &fakeCertExtStore{
		extensions: []*certificate_extensionv1.CustomCertificateExtension{
			{Id: id.String(), Oid: "1.2.3.4", Name: "test", Value: []byte{1, 2, 3}},
		},
	}
	p := &Provider{}
	p.SetStores(store, nil)
	resolved, err := p.resolveCertificateExtensions(context.Background(), []string{id.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 1 || resolved[0].GetId() != id.String() {
		t.Fatalf("expected one resolved extension with id %s, got %v", id.String(), resolved)
	}
}

func TestResolveCertificateExtensionsMissingStore(t *testing.T) {
	id := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	p := &Provider{}
	_, err := p.resolveCertificateExtensions(context.Background(), []string{id.String()})
	if err == nil {
		t.Fatal("expected missing store error")
	}
}

func TestResolveExtendedKeyUsages(t *testing.T) {
	id := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	store := &fakeEKUStore{
		ekus: []*extended_key_usagev1.CustomExtKeyUsage{
			{Id: id.String(), Oid: "1.2.3.4.5", Name: "test"},
		},
	}
	p := &Provider{}
	p.SetStores(nil, store)
	resolved, err := p.resolveExtendedKeyUsages(context.Background(), []string{id.String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 1 || resolved[0].GetId() != id.String() {
		t.Fatalf("expected one resolved EKU with id %s, got %v", id.String(), resolved)
	}
}
