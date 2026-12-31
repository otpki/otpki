package authenticators

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSafeLoginReturnPath(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  string
	}{
		{"", "/"},
		{"/ui/work-items", "/ui/work-items"},
		{"es/ui/settings?tab=keys#details", "/es/ui/settings?tab=keys#details"},
		{"//evil.example", "/evil.example"},
		{"https://evil.example", "/https://evil.example"},
		{"/ui/?next=https://evil.example", "/ui/?next=https://evil.example"},
		{"/ui/a%20b", "/ui/a%20b"},
		{`/\evil.example`, "/"},
		{`\\evil.example`, "/"},
		{"/%5cevil.example", "/"},
		{"/%2f%2fevil.example", "/"},
		{"/\t/evil.example", "/"},
		{"/%09/evil.example", "/"},
		{"/%0d%0a/evil.example", "/"},
		{"/%00evil.example", "/"},
		{"/%7fevil.example", "/"},
		{"/%invalid", "/"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got := safeLoginReturnPath(tc.input)
			require.Equal(t, tc.want, got)
			target, err := url.Parse(got)
			require.NoError(t, err)
			require.Empty(t, target.Host)
			require.False(t, target.IsAbs())
			require.False(t, strings.HasPrefix(target.Path, "//"))
			require.NotContains(t, target.Path, `\`)
		})
	}
}
