package x509

import (
	"context"
	"math/big"
	"sort"

	revocationlistv1 "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
)

func (p *Provider) CreateRevocationLists(ctx context.Context, req *certificateauthority.CreateRevocationListRequest) ([]*revocationlistv1.RevocationList, error) {
	if req == nil || req.CertificateAuthority == nil || req.IssuerCertificate == nil || req.Signer == nil {
		return nil, x509Err.Errorf(ctx, "x509 authority, issuer certificate, and signer are required")
	}
	if err := p.ValidateCertificateAuthority(ctx, req.CertificateAuthority); err != nil {
		return nil, err
	}
	if len(req.IssuerCertificate.GetCertificateChain()) == 0 {
		return nil, x509Err.Errorf(ctx, "x509 issuer certificate chain is empty")
	}
	issuer, err := parseCertificateArtifact(req.IssuerCertificate.GetCertificateChain()[0])
	if err != nil {
		return nil, err
	}

	cfg, err := unmarshalAuthorityConfig(req.CertificateAuthority.GetProviderConfig())
	if err != nil {
		return nil, err
	}

	groups, err := buildCRLPartitions(req, cfg, issuer, req.Signer)
	if err != nil {
		return nil, err
	}

	partitions := make([]string, 0, len(groups))
	for partition := range groups {
		partitions = append(partitions, partition)
	}
	sort.Strings(partitions)

	var result []*revocationlistv1.RevocationList
	for _, partitionID := range partitions {
		initial := big.NewInt(1)
		if value := cfg.GetInitialCrlNumbers()[partitionID]; value != "" {
			// ValidateCertificateAuthority has already checked the format and range.
			initial.SetString(value, 10)
		}
		number := nextCRLNumber(req.CurrentLists, partitionID, initial)
		baseNumber := baseCRLNumber(req.CurrentLists, partitionID)
		if req.Delta && baseNumber == nil {
			return nil, x509Err.Errorf(ctx, "cannot create delta CRL without existing base CRL for partition %q", partitionID)
		}
		if req.Delta && baseNumber.Cmp(initial) < 0 {
			return nil, x509Err.Errorf(ctx, "generate a full CRL at or above the initial CRL number before generating a delta CRL for partition %q", partitionID)
		}
		list, err := createCRL(ctx, req, cfg, issuer, req.Signer, req.AlternativeSigner, partitionID, groups[partitionID], number, baseNumber, req.Delta)
		if err != nil {
			return nil, err
		}
		result = append(result, list)
	}
	return result, nil
}
