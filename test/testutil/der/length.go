// Package der provides shared DER encoding checks for protocol tests.
package der

import (
	"bytes"
	"encoding/asn1"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// LengthCase pairs a payload length with its canonical DER length octets.
type LengthCase struct {
	Length int
	Octets []byte
}

// CheckLengths runs common short/long-form boundaries plus protocol-specific cases.
func CheckLengths(t *testing.T, check func(*testing.T, LengthCase), extra ...LengthCase) {
	t.Helper()
	cases := []LengthCase{
		{0, []byte{0}},
		{1, []byte{1}},
		{127, []byte{0x7f}},
		{128, []byte{0x81, 0x80}},
		{255, []byte{0x81, 0xff}},
		{256, []byte{0x82, 0x01, 0}},
		{65535, []byte{0x82, 0xff, 0xff}},
		{65536, []byte{0x83, 0x01, 0, 0}},
	}
	for _, tc := range append(cases, extra...) {
		t.Run(strconv.Itoa(tc.Length), func(t *testing.T) { check(t, tc) })
	}
}

// CheckTLVLengths checks exact headers and payload round trips using encoding/asn1.
// tag contains the complete encoded tag, including any continuation octets.
func CheckTLVLengths(t *testing.T, tag []byte, encode func([]byte) ([]byte, error), extra ...LengthCase) {
	t.Helper()
	CheckLengths(t, func(t *testing.T, tc LengthCase) {
		t.Helper()
		content := bytes.Repeat([]byte{0xa5}, tc.Length)
		encoded, err := encode(content)
		require.NoError(t, err)
		want := append(bytes.Clone(tag), tc.Octets...)
		require.GreaterOrEqual(t, len(encoded), len(want))
		require.Equal(t, want, encoded[:len(want)])
		var decoded asn1.RawValue
		rest, err := asn1.Unmarshal(encoded, &decoded)
		require.NoError(t, err)
		require.Empty(t, rest)
		require.True(t, bytes.Equal(content, decoded.Bytes), "decoded payload changed")
	}, extra...)
}
