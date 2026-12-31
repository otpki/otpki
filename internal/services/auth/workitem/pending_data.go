package workitem

import (
	"context"

	"github.com/otpki/otpki-pkg/oopsie"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

func NewPendingData(ctx context.Context, msg proto.Message) (*anypb.Any, error) {
	if msg == nil {
		return nil, ErrWorkItemInvalidData.New(ctx, "pending data message is nil")
	}
	pd, err := anypb.New(msg)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "packing pending data")
	}
	return pd, nil
}

func UnmarshalPendingData(ctx context.Context, pd *anypb.Any, msg proto.Message) error {
	if msg == nil {
		return ErrWorkItemInvalidData.New(ctx, "pending data target message is nil")
	}
	if pd == nil || pd.TypeUrl == "" {
		return ErrWorkItemInvalidData.New(ctx, "pending data is empty")
	}
	if err := pd.UnmarshalTo(msg); err != nil {
		return oopsie.In(ServiceName).Wrapf(ctx, err, "unpacking pending data")
	}
	return nil
}

func PendingDataIs(pd *anypb.Any, msg proto.Message) bool {
	return pd != nil && pd.MessageIs(msg)
}

func MarshalPendingDataBlob(ctx context.Context, pd *anypb.Any) ([]byte, error) {
	if pd == nil || pd.TypeUrl == "" {
		return []byte{}, nil
	}
	data, err := proto.Marshal(pd)
	if err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "marshaling pending data envelope")
	}
	return data, nil
}

func UnmarshalPendingDataBlob(ctx context.Context, data []byte) (*anypb.Any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	pd := &anypb.Any{}
	if err := proto.Unmarshal(data, pd); err != nil {
		return nil, oopsie.In(ServiceName).Wrapf(ctx, err, "unmarshaling pending data envelope")
	}
	return pd, nil
}
