package local

import (
	"testing"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/stretchr/testify/require"
)

func TestScopePaginationRequestOwnsProtocolTypeFilter(t *testing.T) {
	t.Parallel()

	input := &queryPB.PaginationRequest{
		Filters: []*queryPB.Filter{
			{
				Column:   "name",
				Operator: queryPB.FilterOperator_FILTER_OPERATOR_ILIKE,
				Values:   []*queryPB.FilterValue{{StringValue: "prod"}},
			},
			{
				Column:   "protocol_type",
				Operator: queryPB.FilterOperator_FILTER_OPERATOR_EQUALS,
				Values:   []*queryPB.FilterValue{{StringValue: "scep"}},
			},
		},
		FilterGroups: []*queryPB.FilterGroup{{
			Operator: queryPB.LogicalOperator_LOGICAL_OPERATOR_OR,
			Filters: []*queryPB.Filter{
				{
					Column:   "protocolType",
					Operator: queryPB.FilterOperator_FILTER_OPERATOR_NOT_EQUALS,
					Values:   []*queryPB.FilterValue{{StringValue: "acme"}},
				},
				{
					Column:   "name",
					Operator: queryPB.FilterOperator_FILTER_OPERATOR_EQUALS,
					Values:   []*queryPB.FilterValue{{StringValue: "public"}},
				},
			},
		}},
	}

	got := scopePaginationRequest(input, "acme")

	require.NotSame(t, input, got)
	require.Len(t, got.Filters, 2)
	require.Equal(t, "name", got.Filters[0].Column)
	require.Equal(t, "protocol_type", got.Filters[1].Column)
	require.Equal(t, queryPB.FilterOperator_FILTER_OPERATOR_EQUALS, got.Filters[1].Operator)
	require.Equal(t, "acme", got.Filters[1].Values[0].GetStringValue())
	require.Len(t, got.FilterGroups, 1)
	require.Len(t, got.FilterGroups[0].Filters, 1)
	require.Equal(t, "name", got.FilterGroups[0].Filters[0].Column)

	// The caller's request remains unchanged.
	require.Len(t, input.Filters, 2)
	require.Len(t, input.FilterGroups[0].Filters, 2)
}

func TestValidateRejectsBlankNamesAndInvalidProtocolTypes(t *testing.T) {
	t.Parallel()

	for _, protocolType := range []string{"", "ACME", "acme.", " acme"} {
		require.False(t, validProtocolType(protocolType), protocolType)
	}
	require.True(t, validProtocolType("acme"))
}
