package issuance

import "github.com/google/uuid"

// EmptyEndEntityProfileID is the stable, hard-coded ID of the bootstrapped
// "empty" end-entity profile. the profile is a real end entity profile that
// imposes no constraints, so callers holding permission on this profile object
// can manage end entities without profile enforced restrictions. the ID must
// never change, every replica bootstraps the same row.
var EmptyEndEntityProfileID = uuid.Must(uuid.Parse("00000000-0000-7000-8000-000000000001")) // v7

const EmptyEndEntityProfileName = "EMPTY"
