package appsecret

import (
	"bytes"
	"testing"
)

func TestKeysAreSeparatedByScopeAndPurpose(t *testing.T) {
	root := Config{EncryptionPassword: "test-root-with-at-least-32-random-bytes"}
	seen := map[string]bool{}
	for _, scope := range []string{"standalone", "scope-one", "scope-two"} {
		for _, purpose := range []string{"session", "test-purpose"} {
			key, err := root.Key(scope, purpose)
			if err != nil || len(key) != 32 || seen[string(key)] {
				t.Fatalf("key collision or invalid key for %s/%s: %v", scope, purpose, err)
			}
			seen[string(key)] = true
			again, err := root.Key(scope, purpose)
			if err != nil || !bytes.Equal(key, again) {
				t.Fatal("unstable key")
			}
			other, err := (Config{EncryptionPassword: root.EncryptionPassword + "another"}).Key(scope, purpose)
			if err != nil || bytes.Equal(key, other) {
				t.Fatal("password did not separate keys")
			}
		}
	}
	for _, password := range []string{"", "short"} {
		if _, err := (Config{EncryptionPassword: password}).Key("standalone", "session"); err == nil {
			t.Fatal("weak root accepted")
		}
	}
}
