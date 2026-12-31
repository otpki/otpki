package converters

import (
	"fmt"
	"strconv"
	"strings"
)

var x509RevocationReasonCodes = map[string]int{
	"": 0, "unspecified": 0, "key_compromise": 1, "ca_compromise": 2,
	"affiliation_changed": 3, "superseded": 4, "cessation_of_operation": 5,
	"certificate_hold": 6, "remove_from_crl": 8, "privilege_withdrawn": 9,
	"aa_compromise": 10,
}

// X509RevocationReasonCode converts an RFC 5280 reason name or number.
func X509RevocationReasonCode(value string) (int, error) {
	normalized := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(value)))
	if code, ok := x509RevocationReasonCodes[normalized]; ok {
		return code, nil
	}
	if code, err := strconv.Atoi(normalized); err == nil && code >= 0 && code <= 10 && code != 7 {
		return code, nil
	}
	return 0, fmt.Errorf("unsupported x509 revocation reason %q", value)
}
