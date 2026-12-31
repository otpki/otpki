package certificate

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSerialToNumeric(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  *big.Int
	}{
		{name: "decimal", input: "1234", want: big.NewInt(1234)},
		{name: "decimal padded", input: "007", want: big.NewInt(7)},
		{name: "decimal trimmed", input: " 42 ", want: big.NewInt(42)},
		{name: "hex prefixed", input: "0x10", want: big.NewInt(16)},
		{name: "hex prefixed uppercase", input: "0XAB", want: big.NewInt(171)},
		{name: "hex prefixed lowercase", input: "0xab", want: big.NewInt(171)},
		{name: "hex prefixed odd length", input: "0x123", want: big.NewInt(291)},
		{name: "hex prefixed padded", input: "0x00ff", want: big.NewInt(255)},
		{name: "colon separated", input: "12:34", want: big.NewInt(4660)},
		{name: "colon separated letters", input: "ab:cd", want: big.NewInt(43981)},
		{name: "space separated", input: "12 34", want: big.NewInt(4660)},
		{name: "bare hex letters", input: "1A2B", want: big.NewInt(6699)},
		{name: "bare hex lowercase", input: "abc", want: big.NewInt(2748)},
		{name: "bare digits are decimal not hex", input: "12", want: big.NewInt(12)},
		{name: "empty", input: "", want: nil},
		{name: "blank", input: "   ", want: nil},
		{name: "bare prefix", input: "0x", want: nil},
		{name: "prefix no digits", input: "0xZZ", want: nil},
		{name: "not hex", input: "xyz", want: nil},
		{name: "invalid separator digit", input: "12:3g", want: nil},
		{name: "non serial display", input: "holder", want: nil},
		{name: "negative", input: "-5", want: nil},
		{name: "decimal point", input: "1.5", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := SerialToNumeric(tt.input)
			if tt.want == nil {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, 0, tt.want.Cmp(got), "SerialToNumeric(%q) = %v, want %v", tt.input, got, tt.want)
		})
	}
}
