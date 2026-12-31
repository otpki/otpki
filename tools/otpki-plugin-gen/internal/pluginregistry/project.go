package pluginregistry

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type MaterializeMode string

const (
	MaterializeAuto    MaterializeMode = "auto"
	MaterializeSymlink MaterializeMode = "symlink"
	MaterializeCopy    MaterializeMode = "copy"
)

type FrontendProjectionOptions struct {
	RoutesOutput string
	LibOutput    string
	Mode         MaterializeMode
}

type projectionFile struct {
	Plugin string
	Source string
	Target string
}

func ProjectFrontend(plugins []Plugin, options FrontendProjectionOptions) error {
	if options.RoutesOutput == "" {
		return fmt.Errorf("frontend routes output is required")
	}
	if options.LibOutput == "" {
		return fmt.Errorf("frontend lib output is required")
	}
	if options.Mode == "" {
		options.Mode = MaterializeAuto
	}
	if options.Mode != MaterializeAuto && options.Mode != MaterializeSymlink && options.Mode != MaterializeCopy {
		return fmt.Errorf("unsupported frontend materialization mode %q", options.Mode)
	}
	if err := validateDistinctOutputs(options.RoutesOutput, options.LibOutput); err != nil {
		return err
	}
	if err := validateOutputOwnership(options.RoutesOutput); err != nil {
		return err
	}
	if err := validateOutputOwnership(options.LibOutput); err != nil {
		return err
	}

	routeFiles, err := collectRouteFiles(plugins)
	if err != nil {
		return err
	}
	libFiles, err := collectLibFiles(plugins)
	if err != nil {
		return err
	}

	if err := materializeProjection(options.RoutesOutput, routeFiles, options.Mode); err != nil {
		return fmt.Errorf("project plugin routes: %w", err)
	}
	if err := materializeProjection(options.LibOutput, libFiles, options.Mode); err != nil {
		return fmt.Errorf("project plugin libraries: %w", err)
	}
	return nil
}

func validateDistinctOutputs(first, second string) error {
	a, err := filepath.Abs(first)
	if err != nil {
		return err
	}
	b, err := filepath.Abs(second)
	if err != nil {
		return err
	}
	if a == b {
		return fmt.Errorf("frontend routes and lib outputs must be different directories")
	}
	if err := requireWithin(a, b); err == nil || requireWithin(b, a) == nil {
		return fmt.Errorf("frontend routes and lib outputs may not contain one another")
	}
	return nil
}

func validateOutputOwnership(output string) error {
	absolute, err := filepath.Abs(output)
	if err != nil {
		return err
	}
	info, err := os.Stat(absolute)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("output %q exists and is not a directory", absolute)
	}
	if _, err := os.Stat(filepath.Join(absolute, GeneratedMarkerName)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("refusing to replace unowned directory %q; remove it once or add %s", absolute, GeneratedMarkerName)
		}
		return err
	}
	return nil
}

func collectRouteFiles(plugins []Plugin) ([]projectionFile, error) {
	owners := make(map[string]projectionFile)
	for _, plugin := range plugins {
		root := plugin.FrontendRoutesDirectory()
		if root == "" {
			continue
		}
		files, err := walkProjectionFiles(plugin.Marker.Name, root, "")
		if err != nil {
			return nil, fmt.Errorf("plugin %q routes: %w", plugin.Marker.Name, err)
		}
		for _, file := range files {
			key := filepath.Clean(file.Target)
			if previous, exists := owners[key]; exists {
				return nil, fmt.Errorf(
					"route file collision at %q: plugin %q (%s) conflicts with plugin %q (%s)",
					filepath.ToSlash(key), previous.Plugin, previous.Source, file.Plugin, file.Source,
				)
			}
			owners[key] = file
		}
	}
	return sortedProjectionFiles(owners), nil
}

func collectLibFiles(plugins []Plugin) ([]projectionFile, error) {
	owners := make(map[string]projectionFile)
	for _, plugin := range plugins {
		root := plugin.FrontendLibDirectory()
		if root == "" {
			continue
		}
		files, err := walkProjectionFiles(plugin.Marker.Name, root, plugin.Marker.Name)
		if err != nil {
			return nil, fmt.Errorf("plugin %q lib: %w", plugin.Marker.Name, err)
		}
		for _, file := range files {
			key := filepath.Clean(file.Target)
			if previous, exists := owners[key]; exists {
				return nil, fmt.Errorf(
					"frontend library collision at %q: plugin %q (%s) conflicts with plugin %q (%s)",
					filepath.ToSlash(key), previous.Plugin, previous.Source, file.Plugin, file.Source,
				)
			}
			owners[key] = file
		}
	}
	return sortedProjectionFiles(owners), nil
}

func walkProjectionFiles(pluginName, root, targetPrefix string) ([]projectionFile, error) {
	result := make([]projectionFile, 0)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != root && entry.IsDir() && shouldSkipDirectory(entry.Name()) {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		target := relative
		if targetPrefix != "" {
			target = filepath.Join(targetPrefix, relative)
		}
		result = append(result, projectionFile{Plugin: pluginName, Source: path, Target: target})
		return nil
	})
	return result, err
}

func sortedProjectionFiles(files map[string]projectionFile) []projectionFile {
	keys := make([]string, 0, len(files))
	for key := range files {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]projectionFile, 0, len(keys))
	for _, key := range keys {
		result = append(result, files[key])
	}
	return result
}

func materializeProjection(output string, files []projectionFile, mode MaterializeMode) error {
	absoluteOutput, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("resolve output %q: %w", output, err)
	}
	parent := filepath.Dir(absoluteOutput)
	if err := os.MkdirAll(parent, 0o755); err != nil { // #nosec G301 -- Generated sources use standard project permissions.
		return fmt.Errorf("create parent directory %q: %w", parent, err)
	}

	staging, err := os.MkdirTemp(parent, ".otpki-plugin-projection-*")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(staging) }()

	if err := os.WriteFile(filepath.Join(staging, GeneratedMarkerName), []byte("generated by otpki-plugin-gen\n"), 0o644); err != nil { // #nosec G306 -- Generated sources use standard project permissions.
		return err
	}
	for _, file := range files {
		target := filepath.Join(staging, file.Target)
		if err := requireWithin(staging, target); err != nil {
			return fmt.Errorf("invalid generated target %q", file.Target)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil { // #nosec G301 -- Generated sources use standard project permissions.
			return fmt.Errorf("create target directory for %q: %w", target, err)
		}
		if err := materializeFile(file.Source, target, mode); err != nil {
			return fmt.Errorf("materialize plugin %q file %q: %w", file.Plugin, file.Source, err)
		}
	}

	if err := replaceOwnedDirectory(absoluteOutput, staging); err != nil {
		return err
	}
	return nil
}

func materializeFile(source, target string, mode MaterializeMode) error {
	if mode == MaterializeCopy {
		return copyFile(source, target)
	}

	relativeSource, err := filepath.Rel(filepath.Dir(target), source)
	if err != nil {
		return err
	}
	if err := os.Symlink(relativeSource, target); err == nil {
		return nil
	} else if mode == MaterializeSymlink {
		return err
	}
	return copyFile(source, target)
}

func copyFile(source, target string) error {
	sourceInfo, err := os.Stat(source)
	if err != nil {
		return err
	}
	input, err := os.Open(source) // #nosec G304 -- Developer-selected workspace files.
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()

	output, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, sourceInfo.Mode().Perm()) // #nosec G304 -- Generated target is checked with requireWithin before materializing the file.
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func replaceOwnedDirectory(output, staging string) error {
	if info, err := os.Stat(output); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("output %q exists and is not a directory", output)
		}
		marker := filepath.Join(output, GeneratedMarkerName)
		if _, markerErr := os.Stat(marker); markerErr != nil {
			if errors.Is(markerErr, fs.ErrNotExist) {
				return fmt.Errorf("refusing to replace unowned directory %q; remove it once or add %s", output, GeneratedMarkerName)
			}
			return markerErr
		}
		if err := os.RemoveAll(output); err != nil {
			return fmt.Errorf("remove previous generated directory %q: %w", output, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if err := os.Rename(staging, output); err != nil {
		return fmt.Errorf("install generated directory %q: %w", output, err)
	}
	return nil
}

func ProjectionCounts(plugins []Plugin) (routes, libraries int) {
	for _, plugin := range plugins {
		if plugin.FrontendRoutesDirectory() != "" {
			routes++
		}
		if plugin.FrontendLibDirectory() != "" {
			libraries++
		}
	}
	return routes, libraries
}

func NormalizeMaterializeMode(value string) (MaterializeMode, error) {
	mode := MaterializeMode(strings.ToLower(strings.TrimSpace(value)))
	switch mode {
	case MaterializeAuto, MaterializeSymlink, MaterializeCopy:
		return mode, nil
	default:
		return "", fmt.Errorf("expected auto, symlink, or copy; got %q", value)
	}
}
