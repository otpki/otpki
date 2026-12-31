package pluginregistry

import (
	"fmt"
	"os"
	"path/filepath"
)

func writeAtomic(path string, contents []byte, mode os.FileMode) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve output %q: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o755); err != nil { // #nosec G301 -- Generated sources use standard project permissions.
		return fmt.Errorf("create output directory for %q: %w", absolute, err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(absolute), ".otpki-plugin-gen-*")
	if err != nil {
		return fmt.Errorf("create temporary output for %q: %w", absolute, err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()

	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary output for %q: %w", absolute, err)
	}
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set mode on temporary output for %q: %w", absolute, err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary output for %q: %w", absolute, err)
	}
	if err := os.Rename(temporaryPath, absolute); err != nil {
		return fmt.Errorf("replace output %q: %w", absolute, err)
	}
	return nil
}
