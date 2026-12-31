package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/otpki/otpki/test/tools"
)

// Keycloak admin API helpers for provisioning throwaway realm users in tests.
// The x509 direct grant maps a certificate's subject CN to a realm username,
// so any test that needs a non-admin identity must create the matching realm
// user first. Everything created here is deleted in test cleanup so the
// shared dev realm keeps no test fixtures.
//
// Defaults match deploy/compose/.env (Keycloak HTTP on 8180, /kc path prefix,
// bootstrap admin/admin). Override with OTPKI_TEST_KEYCLOAK_* env vars.
var (
	keycloakBaseURL       = envOr("OTPKI_TEST_KEYCLOAK_URL", "http://localhost:8180/kc")
	keycloakRealm         = envOr("OTPKI_TEST_KEYCLOAK_REALM", "otpki")
	keycloakAdminUser     = envOr("OTPKI_TEST_KEYCLOAK_ADMIN_USER", "admin")
	keycloakAdminPassword = envOr("OTPKI_TEST_KEYCLOAK_ADMIN_PASSWORD", "admin")
)

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// CreateRealmUser creates a Keycloak user enabled for x509 direct grant login
// and joins it to each named group (created if missing). Groups echo OTPKI
// role names via the realm's group->roles claim mapper, so OIDC role-sync is
// a no-op when an OTPKI role of the same name exists. The user — and any
// group this call created — are deleted during test cleanup.
func CreateRealmUser(t *testing.T, username string, groups ...string) {
	t.Helper()
	token := keycloakAdminToken(t)

	for _, group := range groups {
		ensureRealmGroup(t, token, group)
	}

	groupPaths := make([]string, len(groups))
	for i, g := range groups {
		groupPaths[i] = "/" + g
	}
	// requiredActions must be explicitly empty and the realm's user profile
	// demands email + first/last name — without them the direct grant fails
	// with "Account is not fully set up".
	userID, status, body := keycloakCreate(t, token, "/users", map[string]any{
		"username":        username,
		"firstName":       username,
		"lastName":        username,
		"email":           username + "@otpki.test",
		"enabled":         true,
		"emailVerified":   true,
		"requiredActions": []string{},
		"groups":          groupPaths,
	})
	if status != http.StatusCreated {
		t.Fatalf("create realm user %s: status %d: %s", username, status, body)
	}
	t.Cleanup(func() {
		keycloakDelete(t, "/users/"+userID)
	})
	t.Logf("realm user %s created", username)
}

// ensureRealmGroup creates a top-level realm group if absent. Groups it
// creates are removed in test cleanup.
func ensureRealmGroup(t *testing.T, token, name string) {
	t.Helper()

	if findRealmGroup(t, token, name) {
		return
	}

	groupID, status, body := keycloakCreate(t, token, "/groups", map[string]any{"name": name})
	if status == http.StatusConflict {
		// lost a create race with a parallel test — the group exists now and
		// is owned by the winner's cleanup
		if !findRealmGroup(t, token, name) {
			t.Fatalf("realm group %s: lost create race but not found on re-read", name)
		}
		return
	}
	if status != http.StatusCreated {
		t.Fatalf("create realm group %s: status %d: %s", name, status, body)
	}
	t.Cleanup(func() {
		keycloakDelete(t, "/groups/"+groupID)
	})
}

// findRealmGroup reports whether a top-level group with the exact name exists.
func findRealmGroup(t *testing.T, token, name string) bool {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/admin/realms/%s/groups?exact=true&search=%s", keycloakBaseURL, keycloakRealm, url.QueryEscape(name)), nil)
	tools.FatalIf(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	tools.FatalIf(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tools.FatalIf(t, err)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list realm groups: status %d: %s", resp.StatusCode, body)
	}
	var found []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &found); err != nil || len(found) == 0 {
		return false
	}
	return true
}

// keycloakAdminToken fetches a master-realm admin token via the public
// admin-cli direct grant.
func keycloakAdminToken(t *testing.T) string {
	t.Helper()

	form := url.Values{
		"grant_type": {"password"},
		"client_id":  {"admin-cli"},
		"username":   {keycloakAdminUser},
		"password":   {keycloakAdminPassword},
	}
	resp, err := http.PostForm(
		keycloakBaseURL+"/realms/master/protocol/openid-connect/token", form)
	tools.FatalIf(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	tools.FatalIf(t, err)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("keycloak admin token: status %d: %s", resp.StatusCode, body)
	}
	var tokenResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.AccessToken == "" {
		t.Fatalf("keycloak admin token: %v", err)
	}
	return tokenResp.AccessToken
}

// keycloakCreate POSTs a resource to /admin/realms/{realm}. On 201 it returns
// the id parsed from the Location header along with the status and body.
func keycloakCreate(t *testing.T, token, resourcePath string, payload any) (id string, status int, body []byte) {
	t.Helper()
	raw, err := json.Marshal(payload)
	tools.FatalIf(t, err)
	req, err := http.NewRequest(http.MethodPost,
		keycloakBaseURL+"/admin/realms/"+keycloakRealm+resourcePath, bytes.NewReader(raw))
	tools.FatalIf(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	tools.FatalIf(t, err)
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	tools.FatalIf(t, err)
	if resp.StatusCode != http.StatusCreated {
		return "", resp.StatusCode, body
	}
	location := resp.Header.Get("Location")
	return location[strings.LastIndex(location, "/")+1:], resp.StatusCode, body
}

func keycloakDelete(t *testing.T, resourcePath string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodDelete,
		keycloakBaseURL+"/admin/realms/"+keycloakRealm+resourcePath, nil)
	tools.FatalIf(t, err)
	token := keycloakAdminToken(t)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Logf("cleanup: delete %s failed: %v", resourcePath, err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		t.Logf("cleanup: delete %s: status %d", resourcePath, resp.StatusCode)
	}
}
