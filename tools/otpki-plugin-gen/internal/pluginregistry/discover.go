package pluginregistry

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

func Discover(root string) ([]Plugin, error) {
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin root: %w", err)
	}

	info, err := os.Stat(absoluteRoot)
	if err != nil {
		return nil, fmt.Errorf("stat plugin root %q: %w", absoluteRoot, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("plugin root %q is not a directory", absoluteRoot)
	}

	plugins := make([]Plugin, 0)
	err = filepath.WalkDir(absoluteRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() {
			return nil
		}
		if path != absoluteRoot && shouldSkipDirectory(entry.Name()) {
			return filepath.SkipDir
		}

		markerPath := filepath.Join(path, MarkerName)
		markerInfo, statErr := os.Stat(markerPath)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				return nil
			}
			return statErr
		}
		if markerInfo.IsDir() {
			return fmt.Errorf("plugin marker %q is a directory", markerPath)
		}

		plugin, loadErr := loadPlugin(absoluteRoot, markerPath)
		if loadErr != nil {
			return loadErr
		}
		plugins = append(plugins, plugin)

		// A marked directory is one plugin. Do not discover nested markers inside it.
		return filepath.SkipDir
	})
	if err != nil {
		return nil, fmt.Errorf("discover plugins below %q: %w", absoluteRoot, err)
	}

	slices.SortFunc(plugins, func(a, b Plugin) int {
		return strings.Compare(a.Relative, b.Relative)
	})
	if err := validateUniqueNames(plugins); err != nil {
		return nil, err
	}
	return plugins, nil
}

func shouldSkipDirectory(name string) bool {
	switch name {
	case ".git", ".idea", ".svelte-kit", "node_modules", "build", "dist", "vendor", "coverage":
		return true
	default:
		return false
	}
}

func loadPlugin(discoveryRoot, markerPath string) (Plugin, error) {
	contents, err := os.ReadFile(markerPath) // #nosec G304 -- Developer-selected workspace files.
	if err != nil {
		return Plugin{}, fmt.Errorf("read %q: %w", markerPath, err)
	}

	var marker Marker
	decoder := yaml.NewDecoder(strings.NewReader(string(contents)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&marker); err != nil {
		return Plugin{}, fmt.Errorf("parse %q: %w", markerPath, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Plugin{}, fmt.Errorf("parse %q: multiple YAML documents are not supported", markerPath)
		}
		return Plugin{}, fmt.Errorf("parse %q: %w", markerPath, err)
	}

	root := filepath.Dir(markerPath)
	relative, err := filepath.Rel(discoveryRoot, root)
	if err != nil {
		return Plugin{}, fmt.Errorf("find relative path for %q: %w", root, err)
	}

	applyDefaults(root, &marker, filepath.ToSlash(relative))
	plugin := Plugin{
		Root:       root,
		MarkerPath: markerPath,
		Relative:   filepath.ToSlash(relative),
		Marker:     marker,
	}
	if err := validatePlugin(plugin); err != nil {
		return Plugin{}, err
	}
	return plugin, nil
}

func applyDefaults(root string, marker *Marker, relative string) {
	if marker.Version == 0 {
		marker.Version = 1
	}
	if marker.Name == "" {
		if relative == "." {
			marker.Name = filepath.Base(root)
		} else {
			marker.Name = strings.ReplaceAll(relative, "/", "-")
		}
	}
	if marker.Go != nil {
		if marker.Go.Import == "" {
			marker.Go.Import = "."
		}
		if marker.Go.Function == "" {
			marker.Go.Function = "Register"
		}
	}
	if marker.Frontend != nil {
		applyFrontendDefaults(root, marker.Frontend)
		if marker.Frontend.Function == "" {
			marker.Frontend.Function = "register"
		}
	}
	if marker.Proto != nil {
		if marker.Proto.Directory == "" {
			marker.Proto.Directory = "./proto"
		}
		if marker.Proto.Template == "" {
			marker.Proto.Template = "buf.gen.yaml"
		}
	}
}

func applyFrontendDefaults(root string, frontend *FrontendConfig) {
	if frontend.Entry == "" && isRegularFile(filepath.Join(root, "frontend", "src", "lib", "plugin.ts")) {
		frontend.Entry = "./frontend/src/lib/plugin.ts"
	}
	if frontend.Routes == "" && isDirectory(filepath.Join(root, "frontend", "src", "routes")) {
		frontend.Routes = "./frontend/src/routes"
	}
	if frontend.Lib == "" && isDirectory(filepath.Join(root, "frontend", "src", "lib")) {
		frontend.Lib = "./frontend/src/lib"
	}
	if frontend.Lib == "" && frontend.Entry != "" {
		frontend.Lib = filepath.ToSlash(filepath.Dir(frontend.Entry))
	}
}

func validatePlugin(plugin Plugin) error {
	marker := plugin.Marker
	if marker.Version != 1 {
		return fmt.Errorf("plugin %q uses unsupported marker version %d", plugin.Relative, marker.Version)
	}
	if !isPluginName(marker.Name) {
		return fmt.Errorf("plugin %q has invalid name %q; use lowercase letters, digits, dots, underscores, or hyphens", plugin.Relative, marker.Name)
	}
	if marker.Go == nil && marker.Frontend == nil && marker.Proto == nil {
		return fmt.Errorf("plugin %q has no go, frontend, or proto contribution", marker.Name)
	}

	if marker.Go != nil {
		if err := validateDirectory(plugin, plugin.GoDirectory(), "go import", marker.Go.Import); err != nil {
			return err
		}
		if !isIdentifier(marker.Go.Function) {
			return fmt.Errorf("plugin %q has invalid Go registration function %q", marker.Name, marker.Go.Function)
		}
	}

	if marker.Frontend != nil {
		frontend := marker.Frontend
		if frontend.Entry == "" && frontend.Routes == "" && frontend.Lib == "" {
			return fmt.Errorf("plugin %q frontend section has no entry, routes, or lib contribution", marker.Name)
		}
		if frontend.Entry != "" {
			if err := validateFile(plugin, plugin.FrontendEntryPath(), "frontend entry", frontend.Entry); err != nil {
				return err
			}
			if !isIdentifier(frontend.Function) {
				return fmt.Errorf("plugin %q has invalid frontend registration function %q", marker.Name, frontend.Function)
			}
		}
		if frontend.Routes != "" {
			if err := validateDirectory(plugin, plugin.FrontendRoutesDirectory(), "frontend routes", frontend.Routes); err != nil {
				return err
			}
		}
		if frontend.Lib != "" {
			if err := validateDirectory(plugin, plugin.FrontendLibDirectory(), "frontend lib", frontend.Lib); err != nil {
				return err
			}
		}
	}

	if marker.Proto != nil {
		if err := validateDirectory(plugin, plugin.ProtoDirectory(), "proto directory", marker.Proto.Directory); err != nil {
			return err
		}
		for _, filename := range []string{"buf.yaml", marker.Proto.Template} {
			path := filepath.Join(plugin.ProtoDirectory(), filepath.FromSlash(filename))
			if err := requireWithin(plugin.ProtoDirectory(), path); err != nil {
				return fmt.Errorf("plugin %q proto template must remain inside its proto directory", marker.Name)
			}
			info, err := os.Stat(path)
			if err != nil {
				return fmt.Errorf("plugin %q requires %q: %w", marker.Name, path, err)
			}
			if info.IsDir() {
				return fmt.Errorf("plugin %q requires %q to be a file", marker.Name, path)
			}
		}
	}
	return nil
}

func validateDirectory(plugin Plugin, path, field, configured string) error {
	if err := requireWithin(plugin.Root, path); err != nil {
		return fmt.Errorf("plugin %q %s must remain inside the plugin root", plugin.Marker.Name, field)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("plugin %q %s %q: %w", plugin.Marker.Name, field, configured, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("plugin %q %s %q is not a directory", plugin.Marker.Name, field, configured)
	}
	return nil
}

func validateFile(plugin Plugin, path, field, configured string) error {
	if err := requireWithin(plugin.Root, path); err != nil {
		return fmt.Errorf("plugin %q %s must remain inside the plugin root", plugin.Marker.Name, field)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("plugin %q %s %q: %w", plugin.Marker.Name, field, configured, err)
	}
	if info.IsDir() {
		return fmt.Errorf("plugin %q %s %q is a directory", plugin.Marker.Name, field, configured)
	}
	return nil
}

func requireWithin(root, target string) error {
	relative, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return fmt.Errorf("path escapes root")
	}
	return nil
}

func validateUniqueNames(plugins []Plugin) error {
	seen := make(map[string]string, len(plugins))
	for _, plugin := range plugins {
		if previous, exists := seen[plugin.Marker.Name]; exists {
			return fmt.Errorf("duplicate plugin name %q in %q and %q", plugin.Marker.Name, previous, plugin.Relative)
		}
		seen[plugin.Marker.Name] = plugin.Relative
	}
	return nil
}

func isPluginName(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		if index == 0 || index == len(value)-1 {
			if !isLowerASCII(r) && !isDigitASCII(r) {
				return false
			}
			continue
		}
		if !isLowerASCII(r) && !isDigitASCII(r) && r != '-' && r != '_' && r != '.' {
			return false
		}
	}
	return true
}

func isIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for index, r := range value {
		if index == 0 {
			if r != '_' && !isLowerASCII(r) && (r < 'A' || r > 'Z') {
				return false
			}
			continue
		}
		if r != '_' && !isLowerASCII(r) && (r < 'A' || r > 'Z') && !isDigitASCII(r) {
			return false
		}
	}
	return true
}

func isLowerASCII(r rune) bool { return 'a' <= r && r <= 'z' }
func isDigitASCII(r rune) bool { return '0' <= r && r <= '9' }

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isDirectory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
