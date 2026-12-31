package authenticators

import "testing"

func TestCertificateGrantCacheRejectsInvalidSessionID(t *testing.T) {
	validator := &certGrantValidator{}
	validator.certToSession.Store("fingerprint", 123)
	principal, ok := validator.cacheGet(t.Context(), "fingerprint")
	if ok || principal != nil {
		t.Fatal("invalid cached session ID must not authenticate a principal")
	}
	if _, exists := validator.certToSession.Load("fingerprint"); exists {
		t.Fatal("invalid cached session ID was not evicted")
	}
}
