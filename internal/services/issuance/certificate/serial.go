package certificate

import (
	"encoding/hex"
	"math/big"
	"regexp"
	"strings"
)

var (
	decimalSerialPattern = regexp.MustCompile(`^\d+$`)
	hexSerialPattern     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	hexLetterPattern     = regexp.MustCompile(`[a-fA-F]`)
	serialSeparator      = strings.NewReplacer(":", "", " ", "")
)

// SerialToNumeric normalizes a provider serial representation to the numeric
// x509 serial used by OCSP certIDs. Decimal is canonical; common hex spellings
// (0x.., bare hex containing a-f, colon/octet separated) decode to the same
// integer. Returns nil for representations that are not parseable serials.
func SerialToNumeric(serial string) *big.Int {
	s := strings.Trim(serial, " ")
	if decimalSerialPattern.MatchString(s) {
		n, _ := new(big.Int).SetString(s, 10)
		return n
	}
	prefixed := len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')
	if prefixed {
		s = s[2:]
	}
	separated := strings.ContainsAny(s, ": ")
	hexDigits := strings.Trim(serialSeparator.Replace(s), " ")
	if hexSerialPattern.MatchString(hexDigits) &&
		(prefixed || separated || hexLetterPattern.MatchString(hexDigits)) {
		if len(hexDigits)%2 == 1 {
			hexDigits = "0" + hexDigits
		}
		raw, err := hex.DecodeString(hexDigits)
		if err != nil {
			return nil
		}
		return new(big.Int).SetBytes(raw)
	}
	return nil
}
