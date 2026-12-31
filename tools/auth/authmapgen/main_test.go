package main

import (
	"strings"
	"testing"
)

func TestGenerateConsolidatedAuthMapUsesConfiguredPackage(t *testing.T) {
	t.Parallel()

	code, err := generateConsolidatedAuthMapCode(nil, "permissioncatalog")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(code), "package permissioncatalog") {
		t.Fatalf("generated code used the wrong package:\n%s", code)
	}
}

func TestGenerateConsolidatedAuthMapRejectsInvalidPackage(t *testing.T) {
	t.Parallel()

	if _, err := generateConsolidatedAuthMapCode(nil, "not-a-package"); err == nil {
		t.Fatal("expected an invalid package name to fail")
	}
}
