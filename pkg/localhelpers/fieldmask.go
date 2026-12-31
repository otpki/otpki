package localhelpers

import (
	"fmt"

	maskParser "go.chromium.org/luci/common/proto/mask"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
)

// ApplyFieldMask merges newMsg into oldMsg, restricting updates to mask when provided.
func ApplyFieldMask(oldMsg, newMsg proto.Message, mask *fieldmaskpb.FieldMask) (proto.Message, error) {
	if mask == nil {
		// copy the fields from newMsg into oldMsg
		proto.Merge(oldMsg, newMsg)
		// oldMsg now contains the merged values
		return oldMsg, nil
	}
	mask = proto.CloneOf(mask)
	// normalize field values
	mask.Normalize()

	// parse the mask
	parsedMask, err := maskParser.FromFieldMask(mask, newMsg)
	if err != nil {
		return nil, fmt.Errorf("parsing field mask: %w", err)
	}

	// apply the new message to the old message, using the mask
	err = parsedMask.Merge(newMsg, oldMsg)
	if err != nil {
		return nil, fmt.Errorf("merging field mask: %w", err)
	}
	// oldMsg now contains the new values
	return oldMsg, nil
}
