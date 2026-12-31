package api

import (
	"slices"
	"testing"

	"github.com/otpki/otpki/pkg/config"
)

func RunWithPermutations[T any](
	t *testing.T,
	permutations map[string]TestPermutation,
	setupFn func(*testing.T, TestPermutation) T,
	testFn func(*testing.T, T),
) {
	t.Helper()
	for name, perm := range permutations {
		if !shouldRunPermutation(name, testing.Short()) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testFn(t, setupFn(t, perm))
		})
	}
}

// RunWithPermutationsSequential runs each deployment topology separately.
// Use it for tests that already generate substantial concurrency internally.
func RunWithPermutationsSequential[T any](
	t *testing.T,
	permutations map[string]TestPermutation,
	setupFn func(*testing.T, TestPermutation) T,
	testFn func(*testing.T, T),
) {
	t.Helper()
	for name, perm := range permutations {
		if !shouldRunPermutation(name, testing.Short()) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			testFn(t, setupFn(t, perm))
		})
	}
}

var shortTestPermutations = map[string]struct{}{
	"monolith":             {},
	"split-nats-jetstream": {},
}

func shouldRunPermutation(name string, short bool) bool {
	if !short {
		return true
	}
	_, ok := shortTestPermutations[name]
	return ok
}

type AppType uint8

const (
	AppTypeIssuance AppType = 1 << iota
	AppTypeEnrollment
	AppTypeValidation
)

const AppTypeMonolith = AppTypeIssuance | AppTypeEnrollment | AppTypeValidation

func (t AppType) Has(flag AppType) bool {
	return t&flag != 0
}

func (t AppType) GetPathPrefix() []string {
	var prefixes []string
	if t.Has(AppTypeEnrollment) {
		prefixes = append(prefixes, esRoutePrefix...)
	}
	if t.Has(AppTypeValidation) {
		prefixes = append(prefixes, vsRoutePrefix...)
	}
	if t.Has(AppTypeIssuance) {
		prefixes = append(prefixes, isRoutePrefix...)
	}
	return prefixes
}

// PathPrefixes returns the proxy patterns for one app in this permutation:
// its role prefixes plus the shared surface when the app belongs to the
// primary role pool (issuance > enrollment > validation), mirroring the chart.
func (p TestPermutation) PathPrefixes(app AppType) []string {
	prefixes := app.GetPathPrefix()
	if app.Has(p.primaryRole()) {
		prefixes = append(prefixes, sharedRoutePrefix...)
	}
	return prefixes
}

// primaryRole returns the broadest-capability role hosted by any app in the
// permutation, matching the chart's issuance > enrollment > validation order.
func (p TestPermutation) primaryRole() AppType {
	for _, role := range []AppType{AppTypeIssuance, AppTypeEnrollment, AppTypeValidation} {
		for _, app := range p.Apps {
			if app.Has(role) {
				return role
			}
		}
	}
	return 0
}

func (t AppType) GetDefaultConfig() config.Config {
	conf := config.DefaultConfig()
	conf.App.IssuanceService = t.Has(AppTypeIssuance)
	conf.App.EnrollmentService = t.Has(AppTypeEnrollment)
	conf.App.ValidationService = t.Has(AppTypeValidation)
	return conf
}

type TestPermutation struct {
	Apps           []AppType
	StateProvider  config.StateStoreBackend
	PubSubProvider config.PubSubBackend
}

func (p TestPermutation) StateEnabled() bool {
	return len(p.Apps) > 1
}

func (p TestPermutation) StateStoreProvider() config.StateStoreBackend {
	if p.StateProvider == "" {
		return config.StateStoreBackendMemory
	}
	return p.StateProvider
}

func (p TestPermutation) PubSubEnabled() bool {
	// if any non-monolith app is enabled, pulsar is enabled
	if slices.ContainsFunc(p.Apps, func(a AppType) bool {
		return a != AppTypeMonolith
	}) {
		return true
	}
	return false
}

func (p TestPermutation) PubSubStoreProvider() config.PubSubBackend {
	if p.PubSubProvider == "" {
		return config.PubSubBackendMemory
	}
	return p.PubSubProvider
}

var DefaultTestPermutation = map[string]TestPermutation{
	"monolith": { // true monolith, single instance, no valkey, no pulsar
		Apps: []AppType{
			AppTypeMonolith,
		},
	},
}

// Mirrors deploy/k8s/charts/otpki/files/routes.yaml: REST endpoints route by
// service-namespaced path prefix and gRPC routes by /<fully-qualified-service>
// path prefix. ServeMux needs the exact and subtree patterns listed separately.
// The shared prefix set mirrors the catalog's `shared` section and lands on
// the primary role pool via TestPermutation.PathPrefixes.
var isRoutePrefix = []string{
	"/v1/issuance",
	"/v1/issuance/",
}

var sharedRoutePrefix = []string{
	"/v1/auth",
	"/v1/auth/",
	"/auth",
	"/auth/",
	"/",
}

var esRoutePrefix = []string{
	"/.well-known/brski/",
	"/.well-known/cmp/",
	"/.well-known/est/",
	"/v1/enrollment",
	"/v1/enrollment/",
	"/otpki.public.enrollment.enroller.v1.EnrollerService/",
}

var vsRoutePrefix = []string{
	"/v1/validation",
	"/v1/validation/",
	"/otpki.public.validation.certificate.v1.CertificateService/",
	"/otpki.public.validation.revocation_list.v1.RevocationListService/",
}
