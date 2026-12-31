package endentity

import (
	"github.com/google/go-cmp/cmp"
	eePB "github.com/otpki/otpki/gen/otpki/common/core/end_entity/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
)

func EqualsWithoutDateAndID(ee1, ee2 *eePB.EndEntity) bool {
	return cmp.Equal(ee1, ee2, protocmp.Transform(), protocmp.IgnoreFields(&eePB.EndEntity{}, "id", "created_at", "updated_at"))
}

// Equals checks if two end entities are equal.
func Equals(ee1, ee2 *eePB.EndEntity) bool {
	return proto.Equal(ee1, ee2)
}
