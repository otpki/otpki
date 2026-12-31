package pluginregistry

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"go.yaml.in/yaml/v3"
)

type bufWorkspaceConfig struct {
	Version string               `yaml:"version"`
	Name    string               `yaml:"name,omitempty"`
	Modules []bufWorkspaceModule `yaml:"modules,omitempty"`
	Deps    []string             `yaml:"deps,omitempty"`
}

type bufLock struct {
	Version string       `yaml:"version"`
	Deps    []bufLockDep `yaml:"deps,omitempty"`
}

type bufLockDep struct {
	Name   string `yaml:"name"`
	Commit string `yaml:"commit"`
	Digest string `yaml:"digest"`
}

type bufWorkspaceModule struct {
	Path     string   `yaml:"path"`
	Name     string   `yaml:"name,omitempty"`
	Includes []string `yaml:"includes,omitempty"`
	Excludes []string `yaml:"excludes,omitempty"`
}

type preparedBufWorkspace struct {
	Root             string
	ConfigPath       string
	TemplatePath     string
	PluginProtoFiles []string
}

func prepareBufWorkspace(plugin Plugin, sharedConfigPath string) (*preparedBufWorkspace, error) {
	pluginConfigPath := filepath.Join(plugin.ProtoDirectory(), "buf.yaml")
	pluginConfig, err := readBufWorkspaceConfig(pluginConfigPath)
	if err != nil {
		return nil, fmt.Errorf("read plugin %q Buf configuration: %w", plugin.Marker.Name, err)
	}
	pluginModules := normalizedBufModules(pluginConfig)
	if len(pluginModules) != 1 {
		return nil, fmt.Errorf(
			"plugin %q must define exactly one Buf module when proto-workspace is configured; found %d",
			plugin.Marker.Name,
			len(pluginModules),
		)
	}

	sharedConfig, err := readBufWorkspaceConfig(sharedConfigPath)
	if err != nil {
		return nil, fmt.Errorf("read shared Buf workspace: %w", err)
	}
	sharedModules := normalizedBufModules(sharedConfig)

	root, err := os.MkdirTemp(plugin.Root, ".otpki-plugin-buf-workspace-*")
	if err != nil {
		return nil, fmt.Errorf("create repository-local temporary Buf workspace: %w", err)
	}
	cleanupOnError := true
	defer func() {
		if cleanupOnError {
			_ = os.RemoveAll(root)
		}
	}()

	generated := bufWorkspaceConfig{Version: "v2"}
	generated.Deps = sortedUniqueStrings(append(append([]string{}, sharedConfig.Deps...), pluginConfig.Deps...))

	pluginModule, pluginSource, err := projectBufModule(root, "plugin/0", filepath.Dir(pluginConfigPath), pluginModules[0])
	if err != nil {
		return nil, fmt.Errorf("project plugin %q Buf module: %w", plugin.Marker.Name, err)
	}
	generated.Modules = append(generated.Modules, pluginModule)

	for index, module := range sharedModules {
		projected, _, projectErr := projectBufModule(
			root,
			fmt.Sprintf("shared/%d", index),
			filepath.Dir(sharedConfigPath),
			module,
		)
		if projectErr != nil {
			return nil, fmt.Errorf("project shared Buf module %q: %w", module.Path, projectErr)
		}
		generated.Modules = append(generated.Modules, projected)
	}

	protoFiles, err := collectProtoFiles(pluginSource)
	if err != nil {
		return nil, fmt.Errorf("collect plugin %q proto files: %w", plugin.Marker.Name, err)
	}
	if len(protoFiles) == 0 {
		return nil, fmt.Errorf("plugin %q Buf module contains no .proto files", plugin.Marker.Name)
	}
	// Buf target paths are relative to the workspace input. Because the plugin
	// module is projected at plugin/0, target paths must include that module
	// directory (for example, plugin/0/otpki/foo/v1/foo.proto).
	for index, protoFile := range protoFiles {
		protoFiles[index] = filepath.ToSlash(filepath.Join(pluginModule.Path, filepath.FromSlash(protoFile)))
	}

	configBytes, err := yaml.Marshal(generated)
	if err != nil {
		return nil, fmt.Errorf("encode temporary Buf workspace: %w", err)
	}
	configPath := filepath.Join(root, "buf.yaml")
	if err := os.WriteFile(configPath, configBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write temporary Buf workspace: %w", err)
	}
	if err := writeMergedBufLock(
		root,
		filepath.Dir(sharedConfigPath),
		filepath.Dir(pluginConfigPath),
		generated.Deps,
	); err != nil {
		return nil, err
	}

	templatePath := filepath.Join(root, "buf.gen.yaml")
	pluginTemplatePath := filepath.Join(
		plugin.ProtoDirectory(),
		filepath.FromSlash(plugin.Marker.Proto.Template),
	)
	if err := writeWorkspaceBufGenerateTemplate(pluginTemplatePath, templatePath); err != nil {
		return nil, fmt.Errorf("prepare plugin %q Buf generation template: %w", plugin.Marker.Name, err)
	}

	cleanupOnError = false
	return &preparedBufWorkspace{
		Root:             root,
		ConfigPath:       configPath,
		TemplatePath:     templatePath,
		PluginProtoFiles: protoFiles,
	}, nil
}

func writeWorkspaceBufGenerateTemplate(sourcePath, destinationPath string) error {
	contents, err := os.ReadFile(sourcePath) // #nosec G304 -- Developer-selected workspace files.
	if err != nil {
		return fmt.Errorf("read Buf generation template %q: %w", sourcePath, err)
	}

	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return fmt.Errorf("decode Buf generation template %q: %w", sourcePath, err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("invalid Buf generation template %q: expected a top-level mapping", sourcePath)
	}

	root := document.Content[0]
	for index := 0; index+1 < len(root.Content); index += 2 {
		if root.Content[index].Value != "inputs" {
			continue
		}
		root.Content = append(root.Content[:index], root.Content[index+2:]...)
		break
	}

	generated, err := yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("encode temporary Buf generation template: %w", err)
	}
	if err := os.WriteFile(destinationPath, generated, 0o600); err != nil {
		return fmt.Errorf("write temporary Buf generation template: %w", err)
	}
	return nil
}

func (w *preparedBufWorkspace) Close() error {
	if w == nil || w.Root == "" {
		return nil
	}
	return os.RemoveAll(w.Root)
}

func readBufWorkspaceConfig(path string) (bufWorkspaceConfig, error) {
	contents, err := os.ReadFile(path) // #nosec G304 -- Developer-selected workspace files.
	if err != nil {
		return bufWorkspaceConfig{}, err
	}
	var config bufWorkspaceConfig
	if err := yaml.Unmarshal(contents, &config); err != nil {
		return bufWorkspaceConfig{}, err
	}
	if config.Version != "v2" {
		return bufWorkspaceConfig{}, fmt.Errorf("only Buf v2 configuration is supported, got %q", config.Version)
	}
	return config, nil
}

func normalizedBufModules(config bufWorkspaceConfig) []bufWorkspaceModule {
	if len(config.Modules) != 0 {
		return config.Modules
	}
	return []bufWorkspaceModule{{Path: ".", Name: config.Name}}
}

func projectBufModule(root, destination string, configDirectory string, module bufWorkspaceModule) (bufWorkspaceModule, string, error) {
	if module.Path == "" {
		return bufWorkspaceModule{}, "", fmt.Errorf("module path is required")
	}
	source := filepath.Clean(filepath.Join(configDirectory, filepath.FromSlash(module.Path)))
	info, err := os.Stat(source)
	if err != nil {
		return bufWorkspaceModule{}, "", fmt.Errorf("stat module path %q: %w", source, err)
	}
	if !info.IsDir() {
		return bufWorkspaceModule{}, "", fmt.Errorf("module path %q is not a directory", source)
	}

	target := filepath.Join(root, filepath.FromSlash(destination))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return bufWorkspaceModule{}, "", err
	}
	if err := linkOrCopyDirectory(source, target); err != nil {
		return bufWorkspaceModule{}, "", err
	}

	projected := bufWorkspaceModule{Path: filepath.ToSlash(destination), Name: module.Name}
	projected.Includes, err = rebaseBufPaths(configDirectory, source, destination, module.Includes)
	if err != nil {
		return bufWorkspaceModule{}, "", fmt.Errorf("rebase includes: %w", err)
	}
	projected.Excludes, err = rebaseBufPaths(configDirectory, source, destination, module.Excludes)
	if err != nil {
		return bufWorkspaceModule{}, "", fmt.Errorf("rebase excludes: %w", err)
	}
	return projected, source, nil
}

func rebaseBufPaths(configDirectory, moduleDirectory, destination string, paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	result := make([]string, 0, len(paths))
	for _, configured := range paths {
		absolute := filepath.Clean(filepath.Join(configDirectory, filepath.FromSlash(configured)))
		if err := requireWithin(moduleDirectory, absolute); err != nil {
			return nil, fmt.Errorf("path %q is outside module %q", configured, moduleDirectory)
		}
		relative, err := filepath.Rel(moduleDirectory, absolute)
		if err != nil {
			return nil, err
		}
		result = append(result, filepath.ToSlash(filepath.Join(destination, relative)))
	}
	return result, nil
}

func linkOrCopyDirectory(source, target string) error {
	// A Buf v2 workspace has one buf.yaml at the workspace root. Plugin proto
	// directories also contain their standalone buf.yaml and buf.gen.yaml files,
	// but copying those files into a projected module creates nested workspaces.
	// Project only protobuf sources so every file is governed by the generated
	// workspace configuration at root/buf.yaml.
	return copyProtoModule(source, target)
}

func copyProtoModule(source, target string) error {
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == source {
			return os.MkdirAll(target, 0o700)
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		destination := filepath.Join(target, relative)
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			info, err := os.Stat(resolved)
			if err != nil {
				return err
			}
			if info.IsDir() {
				return copyProtoModule(resolved, destination)
			}
			if filepath.Ext(resolved) != ".proto" {
				return nil
			}
			if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
				return err
			}
			return copyFile(resolved, destination)
		}
		if filepath.Ext(path) != ".proto" {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			return err
		}
		return copyFile(path, destination)
	})
}

func writeMergedBufLock(outputRoot, sharedDirectory, pluginDirectory string, configuredDeps []string) error {
	if len(configuredDeps) == 0 {
		return nil
	}

	available := make(map[string]bufLockDep)
	for _, directory := range []string{sharedDirectory, pluginDirectory} {
		lock, found, err := readOptionalBufLock(filepath.Join(directory, "buf.lock"))
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		for _, dependency := range lock.Deps {
			if previous, exists := available[dependency.Name]; exists && previous != dependency {
				return fmt.Errorf(
					"dependency %q for Buf is locked to different versions in shared and plugin workspaces",
					dependency.Name,
				)
			}
			available[dependency.Name] = dependency
		}
	}

	merged := bufLock{Version: "v2", Deps: make([]bufLockDep, 0, len(configuredDeps))}
	for _, dependencyName := range configuredDeps {
		dependency, exists := available[dependencyName]
		if !exists {
			return fmt.Errorf(
				"dependency %q for Buf has no lock entry; run buf dep update in the shared or plugin proto workspace",
				dependencyName,
			)
		}
		merged.Deps = append(merged.Deps, dependency)
	}
	sort.Slice(merged.Deps, func(i, j int) bool {
		return merged.Deps[i].Name < merged.Deps[j].Name
	})

	contents, err := yaml.Marshal(merged)
	if err != nil {
		return fmt.Errorf("encode temporary Buf lock: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outputRoot, "buf.lock"), contents, 0o600); err != nil {
		return fmt.Errorf("write temporary Buf lock: %w", err)
	}
	return nil
}

func readOptionalBufLock(path string) (bufLock, bool, error) {
	contents, err := os.ReadFile(path) // #nosec G304 -- Developer-selected workspace files.
	if err != nil {
		if os.IsNotExist(err) {
			return bufLock{}, false, nil
		}
		return bufLock{}, false, fmt.Errorf("read Buf lock %q: %w", path, err)
	}

	var lock bufLock
	if err := yaml.Unmarshal(contents, &lock); err != nil {
		return bufLock{}, false, fmt.Errorf("decode Buf lock %q: %w", path, err)
	}
	if lock.Version != "v2" {
		return bufLock{}, false, fmt.Errorf("invalid Buf lock %q: expected version v2, got %q", path, lock.Version)
	}
	return lock, true, nil
}

func collectProtoFiles(root string) ([]string, error) {
	files := make([]string, 0)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && shouldSkipDirectory(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(entry.Name()) != ".proto" {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(relative))
		return nil
	})
	sort.Strings(files)
	return files, err
}

func sortedUniqueStrings(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != "" {
			set[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
