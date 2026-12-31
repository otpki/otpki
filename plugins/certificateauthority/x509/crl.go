package x509

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strconv"
	"time"

	stdx509 "github.com/otpki/iogo/crypto/x509"

	"github.com/otpki/otpki-pkg/oids"
	certificateauthorityv1 "github.com/otpki/otpki/gen/otpki/common/core/certificate_authority/v1"
	revocationlistv1 "github.com/otpki/otpki/gen/otpki/common/core/revocation_list/v1"
	"github.com/otpki/otpki/pkg/converters"
	"github.com/otpki/otpki/pkg/partition"
	"github.com/otpki/otpki/pkg/sdk/plugin/certificateauthority"
	x509v1 "github.com/otpki/otpki/plugins/certificateauthority/x509/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func nextCRLNumber(current []*revocationlistv1.RevocationList, partition string, initial *big.Int) *big.Int {
	number := new(big.Int).Set(initial)
	for _, list := range current {
		if list == nil || list.GetPartitionIdentifier() != partition {
			continue
		}
		candidate, ok := new(big.Int).SetString(list.GetNumber(), 10)
		if ok && candidate.Cmp(number) >= 0 {
			number.Add(candidate, big.NewInt(1))
		}
	}
	return number
}

func baseCRLNumber(current []*revocationlistv1.RevocationList, partition string) *big.Int {
	var base *big.Int
	for _, list := range current {
		if list == nil || list.GetPartitionIdentifier() != partition || list.GetIsDelta() {
			continue
		}
		candidate, ok := new(big.Int).SetString(list.GetNumber(), 10)
		if ok && (base == nil || candidate.Cmp(base) > 0) {
			base = candidate
		}
	}
	return base
}

func baseCRLSerials(current []*revocationlistv1.RevocationList, partition string) (map[string]struct{}, error) {
	baseNumber := baseCRLNumber(current, partition)
	if baseNumber == nil {
		return nil, nil
	}
	for _, list := range current {
		if list == nil || list.GetPartitionIdentifier() != partition || list.GetIsDelta() {
			continue
		}
		if list.GetNumber() == baseNumber.String() {
			crl, err := stdx509.ParseRevocationList(list.GetArtifact().GetData())
			if err != nil {
				return nil, x509Err.Base().Wrapf(err, "parse base CRL for partition %q", partition)
			}
			serials := make(map[string]struct{}, len(crl.RevokedCertificateEntries))
			for _, entry := range crl.RevokedCertificateEntries {
				serials[entry.SerialNumber.String()] = struct{}{}
			}
			return serials, nil
		}
	}
	return nil, nil
}

func partitionMode(mode x509v1.PartitionMode) partition.Mode {
	switch mode {
	case x509v1.PartitionMode_PARTITION_MODE_FIXED:
		return partition.ModeFixed
	case x509v1.PartitionMode_PARTITION_MODE_MSCOMPAT:
		return partition.ModeKey
	default:
		return partition.ModeNone
	}
}

func buildCRLPartitions(req *certificateauthority.CreateRevocationListRequest, cfg *x509v1.AuthorityConfig, _ *stdx509.Certificate, signer crypto.Signer) (map[string][]stdx509.RevocationListEntry, error) {
	mode := partitionMode(cfg.GetCrlPartitionMode())
	groups := make(map[string][]stdx509.RevocationListEntry)
	baseSerialsCache := make(map[string]map[string]struct{})

	if mode == partition.ModeFixed {
		for i := int64(1); i <= cfg.GetNumCrlPartitions(); i++ {
			groups[strconv.FormatInt(i, 10)] = nil
		}
	}
	if mode == partition.ModeKey && len(cfg.GetInitialCrlNumbers()) > 0 {
		partitionID, err := partition.KeyToPartitionID(signer.Public())
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "generate partition id")
		}
		if _, configured := cfg.GetInitialCrlNumbers()[partitionID]; configured {
			groups[partitionID] = nil
		}
	}

	for _, model := range req.Certificates {
		if model == nil || model.GetRevocationMetadata() == nil {
			continue
		}

		var serial *big.Int
		var notAfter time.Time
		var cert *stdx509.Certificate
		if len(model.GetCertificateChain()) > 0 {
			var err error
			cert, err = parseCertificateArtifact(model.GetCertificateChain()[0])
			if err != nil {
				return nil, err
			}
			serial = cert.SerialNumber
			notAfter = cert.NotAfter
		} else {
			if s, ok := new(big.Int).SetString(model.GetSerialDisplay(), 10); ok {
				serial = s
			}
			if serial == nil {
				continue
			}
			if model.GetNotAfter() != nil {
				notAfter = model.GetNotAfter().AsTime()
			}
		}

		revokedAt := model.GetRevocationMetadata().GetRevokedAt()
		if revokedAt == nil || revokedAt.CheckValid() != nil {
			return nil, x509Err.Base().Errorf("x509 revoked certificate %s has invalid revocation time", model.GetSerialDisplay())
		}
		reason, err := converters.X509RevocationReasonCode(model.GetRevocationMetadata().GetRevocationReason())
		if err != nil {
			return nil, err
		}

		partitionID := model.GetRevocationMetadata().GetPartitionIdentifier()
		if partitionID == "" {
			partitionID, err = partition.GeneratePartitionID(serial, mode, cfg.GetNumCrlPartitions(), partition.WithSigner(signer))
			if err != nil {
				return nil, x509Err.Base().Wrapf(err, "generate partition id")
			}
		}

		if !cfg.GetCrlIncludeExpired() && !notAfter.IsZero() && notAfter.Before(time.Now()) {
			continue
		}

		if req.Delta {
			baseSerials, ok := baseSerialsCache[partitionID]
			if !ok {
				var err error
				baseSerials, err = baseCRLSerials(req.CurrentLists, partitionID)
				if err != nil {
					return nil, err
				}
				baseSerialsCache[partitionID] = baseSerials
			}
			if baseSerials != nil {
				if _, exists := baseSerials[serial.String()]; exists {
					continue
				}
			}
		}

		entry := stdx509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: revokedAt.AsTime(),
			ReasonCode:     reason,
		}
		groups[partitionID] = append(groups[partitionID], entry)
	}

	if len(groups) == 0 {
		groups[""] = nil
	}
	return groups, nil
}

func createCRL(ctx context.Context, req *certificateauthority.CreateRevocationListRequest, cfg *x509v1.AuthorityConfig, issuer *stdx509.Certificate, signer, altSigner crypto.Signer, partitionID string, entries []stdx509.RevocationListEntry, number, baseNumber *big.Int, delta bool) (*revocationlistv1.RevocationList, error) {
	now := time.Now().UTC().Truncate(time.Second)
	lifetime := 7 * 24 * time.Hour
	if cfg.GetCrlValidityPeriod() != nil {
		if err := cfg.GetCrlValidityPeriod().CheckValid(); err != nil {
			return nil, x509Err.Base().Wrapf(err, "invalid CRL validity period")
		}
		lifetime = cfg.GetCrlValidityPeriod().AsDuration()
	}

	sigAlgo, err := converters.ConvertProtoToSignatureAlgorithm(cfg.SignatureAlgorithm)
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "failed to convert CA signature algo")
	}
	template := &stdx509.RevocationList{
		Number:                    number,
		ThisUpdate:                now,
		NextUpdate:                now.Add(lifetime),
		RevokedCertificateEntries: entries,
		SignatureAlgorithm:        sigAlgo,
	}
	if altSigner != nil {
		altSigAlgo, err := converters.ConvertProtoToSignatureAlgorithm(cfg.AlternativeSignatureAlgorithm)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "failed to convert CA alt signature algo")
		}
		template.AlternativeSignatureAlgorithm = altSigAlgo
	}

	if delta {
		deltaLifetime := 24 * time.Hour
		if cfg.GetDeltaCrlValidityPeriod() != nil {
			if err := cfg.GetDeltaCrlValidityPeriod().CheckValid(); err != nil {
				return nil, x509Err.Base().Wrapf(err, "invalid delta CRL validity period")
			}
			deltaLifetime = cfg.GetDeltaCrlValidityPeriod().AsDuration()
		}
		template.NextUpdate = now.Add(deltaLifetime)
		der, err := asn1.Marshal(baseNumber)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "marshal delta CRL indicator")
		}
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{Id: oids.OidDeltaCRLIndicator, Critical: true, Value: der})
	}

	if cfg.GetIncludeCrlIssuingDistributionPoint() {
		// Delta CRLs must use the same scope as the corresponding base CRL.
		uris, err := renderURIs(ctx, cfg.GetCrlDistributionPointUris(), req.CertificateAuthority, issuer, issuer.SerialNumber.String(), partitionID)
		if err != nil {
			return nil, x509Err.Base().Wrapf(err, "render issuing distribution point URIs")
		}
		extension, err := buildIssuingDistributionPoint(uris)
		if err != nil {
			return nil, err
		}
		template.ExtraExtensions = append(template.ExtraExtensions, extension)
	}

	var der []byte
	if altSigner != nil {
		der, err = stdx509.CreateRevocationListWithAltSigner(rand.Reader, template, issuer, signer, altSigner)
	} else {
		der, err = stdx509.CreateRevocationList(rand.Reader, template, issuer, signer)
	}
	if err != nil {
		return nil, x509Err.Base().Wrapf(err, "create x509 CRL for partition %q", partitionID)
	}

	list := &revocationlistv1.RevocationList{
		Artifact:               &certificateauthorityv1.CertificateAuthorityArtifact{Format: FormatCRLDER, Data: der},
		CertificateAuthorityId: req.CertificateAuthority.GetId(),
		Number:                 number.String(),
		SigningKeyId:           req.CertificateAuthority.GetKeyId(),
		PartitionIdentifier:    partitionID,
		ThisUpdate:             timestamppb.New(now),
		NextUpdate:             timestamppb.New(template.NextUpdate),
		IsDelta:                delta,
	}
	if delta && baseNumber != nil {
		list.BaseNumber = baseNumber.String()
	}
	return list, nil
}
