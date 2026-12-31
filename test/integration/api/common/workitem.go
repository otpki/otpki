package common

import (
	"bytes"
	"fmt"
	"net/http"
	"testing"
	"time"

	queryPB "buf.build/gen/go/omnitrust/pgprotopaginate/protocolbuffers/go/otpki/pgprotopaginate/v1"
	"github.com/google/uuid"
	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	publicAuthPB "github.com/otpki/otpki/gen/otpki/public/auth/work_item/v1"
	"github.com/otpki/otpki/test/integration/api"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"
)

func GetWorkItemList(t *testing.T, client *api.Client) *publicAuthPB.GetWorkItemListResponse {
	t.Helper()
	resp, data := client.Get(t, "/v1/auth/work-items")
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*publicAuthPB.GetWorkItemListResponse](t, data)
}

func GetPendingWorkItemList(t *testing.T, client *api.Client) *publicAuthPB.GetWorkItemListResponse {
	t.Helper()
	body, err := protojson.Marshal(&queryPB.PaginationRequest{
		PageSize: 10,
		Sort:     []*queryPB.SortEntry{{Column: "created_at", Order: queryPB.SortOrder_SORT_ORDER_DESC}},
		Filters: []*queryPB.Filter{{
			Column: "status", Operator: queryPB.FilterOperator_FILTER_OPERATOR_EQUALS,
			Values: []*queryPB.FilterValue{{StringValue: "1"}},
		}},
	})
	require.NoError(t, err)
	resp, data := client.Put(t, "/v1/auth/work-items", bytes.NewReader(body))
	api.CheckResponse(t, resp, data, 200)
	return UnmarshalAnyProto[*publicAuthPB.GetWorkItemListResponse](t, data)
}

func GetWorkItem(t *testing.T, client *api.Client, id uuid.UUID) *authPB.WorkItem {
	t.Helper()
	resp, data := client.Get(t, fmt.Sprintf("/v1/auth/work-items/%s", id))
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*publicAuthPB.GetWorkItemResponse](t, data)
	return pbResp.WorkItem
}

func ApproveWorkItem(t *testing.T, client *api.Client, id uuid.UUID) {
	t.Helper()
	resp, data := client.Post(t, fmt.Sprintf("/v1/auth/work-items/%s/approve", id), nil)
	api.CheckResponse(t, resp, data, 200)
}

func UpdateWorkItemPendingData(t *testing.T, client *api.Client, id uuid.UUID, pendingData *anypb.Any) *authPB.WorkItem {
	t.Helper()
	resp, data := UpdateWorkItemPendingDataRaw(t, client, id, pendingData)
	api.CheckResponse(t, resp, data, 200)
	pbResp := UnmarshalAnyProto[*publicAuthPB.UpdateWorkItemPendingDataResponse](t, data)
	return pbResp.WorkItem
}

func UpdateWorkItemPendingDataRaw(t *testing.T, client *api.Client, id uuid.UUID, pendingData *anypb.Any) (*http.Response, []byte) {
	t.Helper()
	jsonReq, err := protojson.Marshal(&publicAuthPB.UpdateWorkItemPendingDataRequest{
		Id:          id.String(),
		PendingData: pendingData,
	})
	require.NoError(t, err)
	return client.Put(t, fmt.Sprintf("/v1/auth/work-items/%s/pending-data", id), bytes.NewBuffer(jsonReq))
}

func RejectWorkItem(t *testing.T, client *api.Client, id uuid.UUID) {
	t.Helper()
	resp, data := client.Post(t, fmt.Sprintf("/v1/auth/work-items/%s/reject", id), nil)
	api.CheckResponse(t, resp, data, 200)
}

func RequireSinglePendingWorkItemByResourceType(t *testing.T, client *api.Client, resourceType authPB.Resource) *authPB.WorkItem {
	t.Helper()

	workItems := GetPendingWorkItemList(t, client)
	var matches []*authPB.WorkItem
	for _, item := range workItems.Data {
		if item.ResourceType == resourceType {
			matches = append(matches, item)
		}
	}
	require.Len(t, matches, 1, "expected exactly one pending work item for resource type %s", resourceType.String())
	return matches[0]
}

func RequireSinglePendingWorkItemByResource(t *testing.T, client *api.Client, resourceType authPB.Resource, resourceID uuid.UUID) *authPB.WorkItem {
	t.Helper()

	// the list read can land on a peer replica whose store cache learns of
	// the work item through pulse invalidation - allow it to converge
	var matches []*authPB.WorkItem
	require.Eventually(t, func() bool {
		matches = matches[:0]
		for _, item := range GetPendingWorkItemList(t, client).Data {
			if item.ResourceType == resourceType && item.GetResourceIdUUID() == resourceID {
				matches = append(matches, item)
			}
		}
		return len(matches) == 1
	}, 10*time.Second, 50*time.Millisecond, "expected exactly one pending work item for resource type %s and resource %s", resourceType.String(), resourceID)
	return matches[0]
}
