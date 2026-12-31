package identifier

import (
	"regexp"
	"strings"

	"github.com/samber/oops"
)

var pattern = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)

func Parse(value, kind string) (string, error) {
	value = strings.TrimSpace(value)
	if !pattern.MatchString(value) {
		return "", oops.Errorf("invalid %s ID %q", kind, value)
	}
	return value, nil
}
