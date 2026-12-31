package api

import (
	"context"
	"time"

	query "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	certificatev1 "github.com/otpki/otpki/gen/otpki/common/core/certificate/v1"
	metricsPB "github.com/otpki/otpki/gen/otpki/public/issuance/metrics/v1"
	metricsPBConnect "github.com/otpki/otpki/gen/otpki/public/issuance/metrics/v1/metricsv1connect"
	"github.com/otpki/otpki/internal/services/issuance/certificate"
	"github.com/otpki/otpki/internal/services/issuance/certificateauthority"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type ServiceHandler struct {
	metricsPBConnect.UnimplementedMetricsServiceHandler
	iscStore certificate.Store
	caStore  certificateauthority.Store
}

func NewServiceHandler(iscStore certificate.Store, caStore certificateauthority.Store) *ServiceHandler {
	return &ServiceHandler{iscStore: iscStore, caStore: caStore}
}

func (s *ServiceHandler) GetDashboardMetrics(ctx context.Context, req *metricsPB.GetDashboardMetricsRequest) (*metricsPB.GetDashboardMetricsResponse, error) {
	// Default range is last 30 days
	endTime := time.Now()
	startTime := endTime.Add(-30 * 24 * time.Hour)

	if req.StartTime != nil {
		startTime = req.StartTime.AsTime()
	}
	if req.EndTime != nil {
		endTime = req.EndTime.AsTime()
	}

	// Default trend data points
	trendDataPoints := uint32(7)
	if req.TrendDataPoints > 0 {
		trendDataPoints = req.TrendDataPoints
	}

	metrics := &metricsPB.DashboardMetrics{
		Timestamp: timestamppb.New(time.Now()),
	}

	// Chart 1: Certificate Status Distribution
	certStatus, err := s.buildCertificateStatusDistribution(ctx)
	if err != nil {
		return nil, err
	}
	metrics.CertificateStatus = certStatus

	// Chart 2: Certificate Issuance Trend
	issuanceTrend, err := s.buildIssuanceTrend(ctx, startTime, endTime, trendDataPoints)
	if err != nil {
		return nil, err
	}
	metrics.IssuanceTrend = issuanceTrend

	// Chart 3: CA Hierarchy Overview
	caHierarchy, err := s.buildCAHierarchy(ctx)
	if err != nil {
		return nil, err
	}
	metrics.CaHierarchy = caHierarchy

	// Chart 4: Protocol Usage Distributions
	protocolUsage, err := s.buildProtocolUsage(ctx)
	if err != nil {
		return nil, err
	}
	metrics.ProtocolUsage = protocolUsage

	return &metricsPB.GetDashboardMetricsResponse{
		Metrics: metrics,
	}, nil
}

func (s *ServiceHandler) buildCertificateStatusDistribution(ctx context.Context) (*metricsPB.CertificateStatusDistribution, error) {
	// allCerts, _, err := s.DB.Certificates.PaginatedQuery(nil, nil)
	limit, offset := int64(999), int64(0)
	pq := query.PaginationRequest{
		PageSize: limit,
		Skip:     offset,
		Sort: []*query.SortEntry{{
			Column: "id",
			Order:  query.SortOrder_SORT_ORDER_ASC,
		}},
	}
	resp, _, err := s.iscStore.GetCertificateList(ctx, &pq)
	if err != nil {
		return nil, err
	}

	dist := &metricsPB.CertificateStatusDistribution{}
	now := time.Now()
	thirtyDaysFromNow := now.Add(30 * 24 * time.Hour)

	for _, cert := range resp {
		switch {
		case cert.RevocationMetadata != nil && cert.RevocationMetadata.RevokedAt != nil:
			dist.Revoked++
		case cert.NotAfter.AsTime().Before(now):
			dist.Expired++
		case cert.NotAfter.AsTime().Before(thirtyDaysFromNow):
			dist.ExpiringSoon++
		default:
			dist.Active++
		}
	}

	return dist, nil
}

func (s *ServiceHandler) buildIssuanceTrend(ctx context.Context, startTime, endTime time.Time, dataPoints uint32) ([]*metricsPB.TimeSeriesDataPoint, error) {
	// Interval between data points
	duration := endTime.Sub(startTime)
	interval := duration / time.Duration(dataPoints)

	trend := make([]*metricsPB.TimeSeriesDataPoint, 0, dataPoints)

	// Get all certs issued within the time range
	limit, offset := int64(999), int64(0)
	pq := query.PaginationRequest{
		PageSize: limit,
		Skip:     offset,
		Sort: []*query.SortEntry{{
			Column: "id",
			Order:  query.SortOrder_SORT_ORDER_ASC,
		}},
		Filters: []*query.Filter{{
			Column:   "created_at",
			Operator: query.FilterOperator_FILTER_OPERATOR_BETWEEN,
			Values:   []*query.FilterValue{{TimestampValue: timestamppb.New(startTime)}, {TimestampValue: timestamppb.New(endTime)}},
		}},
	}

	resp, _, err := s.iscStore.GetCertificateList(ctx, &pq)
	if err != nil {
		return nil, err
	}

	// Buckets for each time period
	for i := range dataPoints {
		periodStart := startTime.Add(time.Duration(i) * interval)
		periodEnd := periodStart.Add(interval)

		count := int64(0)
		for _, cert := range resp {
			if cert.CreatedAt.AsTime().After(periodStart) && cert.CreatedAt.AsTime().Before(periodEnd) {
				count++
			}
		}

		// Label based on interval duration
		var label string
		switch {
		case interval < 24*time.Hour:
			label = periodStart.Format("Jan 2 15:04")
		case interval < 7*24*time.Hour:
			label = periodStart.Format("Jan 2")
		default:
			label = periodStart.Format("Jan 2006")
		}

		trend = append(trend, &metricsPB.TimeSeriesDataPoint{
			Timestamp: timestamppb.New(periodStart),
			Count:     count,
			Label:     label,
		})
	}

	return trend, nil
}

func (s *ServiceHandler) buildCAHierarchy(ctx context.Context) (*metricsPB.CAHierarchyOverview, error) {
	// Count issued certs by the CA certificate that issued them.
	limit, offset := int64(999), int64(0)
	pq := query.PaginationRequest{
		PageSize: limit,
		Skip:     offset,
		Sort: []*query.SortEntry{{
			Column: "id",
			Order:  query.SortOrder_SORT_ORDER_ASC,
		}},
	}
	certs, _, err := s.iscStore.GetCertificateList(ctx, &pq)
	if err != nil {
		return nil, err
	}

	// Associate issuance count w/ ca entity
	cas, _, err := s.caStore.GetCertificateAuthorityList(ctx, &query.PaginationRequest{
		PageSize: limit,
		Skip:     offset,
		Sort: []*query.SortEntry{{
			Column: "id",
			Order:  query.SortOrder_SORT_ORDER_ASC,
		}},
	})
	if err != nil {
		return nil, err
	}

	overview := &metricsPB.CAHierarchyOverview{
		TotalCas: int64(len(cas)),
		Nodes:    make([]*metricsPB.CANode, 0, len(cas)),
	}

	for _, ca := range cas {
		var certCount int64
		for _, cert := range certs {
			if cert.IssuanceMetadata != nil && cert.IssuanceMetadata.IssuedByCertificateAuthorityId == ca.GetId() {
				certCount++
			}
		}

		overview.Nodes = append(overview.Nodes, &metricsPB.CANode{
			Id:                 ca.GetId(),
			Name:               ca.GetName(),
			ParentId:           uuid.Nil.String(), // TODO: rm this and depth, we use neither
			CertificatesIssued: certCount,
			Depth:              0,
			IsActive:           certCount > 0,
		})

		if certCount > 0 {
			overview.ActiveCas++
		}
	}

	return overview, nil
}

func (s *ServiceHandler) buildProtocolUsage(ctx context.Context) ([]*metricsPB.ProtocolUsageMetric, error) {
	// Get all certs to count by protocol
	limit, offset := int64(999), int64(0)
	pq := query.PaginationRequest{
		PageSize: limit,
		Skip:     offset,
		Sort: []*query.SortEntry{{
			Column: "id",
			Order:  query.SortOrder_SORT_ORDER_ASC,
		}},
	}
	resp, meta, err := s.iscStore.GetCertificateList(ctx, &pq)
	if err != nil {
		return nil, err
	}

	// Count certs by protocol
	protocolCertCounts := make(map[certificatev1.IssuingProtocol]int64)
	for _, cert := range resp {
		if cert.IssuanceMetadata != nil {
			protocolCertCounts[cert.IssuanceMetadata.ProtocolUsed]++
		}
	}

	// Get protocol configs
	// acmePConfigCount, err := s.DB.ACMEProtocolConfigs.Count()
	// if err != nil {
	//	return nil, err
	// }
	// estPConfigCount, err := s.DB.ESTProtocolConfigs.Count()
	// if err != nil {
	//	return nil, err
	// }
	// msaePConfigCount, err := s.DB.MSAEProtocolConfigs.Count()
	// if err != nil {
	//	return nil, err
	// }
	// scepPConfigCount, err := s.DB.ESTProtocolConfigs.Count()
	// if err != nil {
	//	return nil, err
	// }

	// Count configs by protocol type
	protocolConfigCounts := map[certificatev1.IssuingProtocol]int64{
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_ACME: 0,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_EST:  0,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_MSAE: 0,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_SCEP: 0,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_CMP:  0,
	}

	// Build metrics
	metrics := make([]*metricsPB.ProtocolUsageMetric, 0)

	// Include all known protocol types (excluding UNSPECIFIED)
	allProtocols := map[certificatev1.IssuingProtocol]bool{
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_API:    true,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_SCEP:   true,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_ACME:   true,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_EST:    true,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_MSAE:   true,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_CMP:    true,
		certificatev1.IssuingProtocol_ISSUING_PROTOCOL_IMPORT: true,
	}

	// Create metric for each protocol
	for protocol := range allProtocols {
		certCount := protocolCertCounts[protocol]
		configCount := protocolConfigCounts[protocol]

		percentage := 0.0
		if meta.TotalCount > 0 {
			percentage = float64(certCount) / float64(meta.TotalCount) * 100
		}

		metric := &metricsPB.ProtocolUsageMetric{
			ProtocolName:     protocol.String(),
			CertificateCount: certCount,
			ConfigCount:      configCount,
			Percentage:       percentage,
		}

		metrics = append(metrics, metric)
	}

	return metrics, nil
}
