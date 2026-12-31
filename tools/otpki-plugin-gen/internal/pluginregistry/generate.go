package pluginregistry

import (
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"
)

type GoOptions struct {
	Output         string
	Package        string
	RegistryImport string
	RegistryType   string
	Function       string
}

type TypeScriptOptions struct {
	Output             string
	RegistryImport     string
	RegistryType       string
	Function           string
	ProjectedLibImport string
}

type goLoaderData struct {
	Package        string
	RegistryImport string
	RegistryType   string
	Function       string
	Plugins        []goLoaderPlugin
}

type goLoaderPlugin struct {
	Index      int
	Name       string
	ImportPath string
	Function   string
}

type typeScriptLoaderData struct {
	RegistryImport    string
	RegistryType      string
	GeneratedFunction string
	Plugins           []typeScriptLoaderPlugin
}

type typeScriptLoaderPlugin struct {
	Index      int
	ImportPath string
	Function   string
}

func GenerateGo(plugins []Plugin, options GoOptions) error {
	if err := validateGoOptions(&options); err != nil {
		return err
	}

	data := goLoaderData{
		Package:        options.Package,
		RegistryImport: options.RegistryImport,
		RegistryType:   options.RegistryType,
		Function:       options.Function,
	}
	for index, plugin := range filterGoPlugins(plugins) {
		importPath, err := goImportPath(plugin.GoDirectory())
		if err != nil {
			return fmt.Errorf("plugin %q: %w", plugin.Marker.Name, err)
		}
		data.Plugins = append(data.Plugins, goLoaderPlugin{
			Index:      index,
			Name:       plugin.Marker.Name,
			ImportPath: importPath,
			Function:   plugin.Marker.Go.Function,
		})
	}

	generated, err := executeCodeTemplate("Go plugin loader", goLoaderTemplate, data)
	if err != nil {
		return err
	}
	formatted, err := format.Source(generated)
	if err != nil {
		return fmt.Errorf("format generated Go source: %w\n%s", err, generated)
	}
	return writeAtomic(options.Output, formatted, 0o644)
}

func GenerateTypeScript(plugins []Plugin, options TypeScriptOptions) error {
	if err := validateTypeScriptOptions(&options); err != nil {
		return err
	}

	outputDirectory, err := filepath.Abs(filepath.Dir(options.Output))
	if err != nil {
		return fmt.Errorf("resolve TypeScript output directory: %w", err)
	}

	data := typeScriptLoaderData{
		RegistryImport:    options.RegistryImport,
		RegistryType:      options.RegistryType,
		GeneratedFunction: options.Function,
	}
	for index, plugin := range filterFrontendEntryPlugins(plugins) {
		importPath, err := frontendImportPath(plugin, outputDirectory, options.ProjectedLibImport)
		if err != nil {
			return err
		}
		data.Plugins = append(data.Plugins, typeScriptLoaderPlugin{
			Index:      index,
			ImportPath: importPath,
			Function:   plugin.Marker.Frontend.Function,
		})
	}

	generated, err := executeCodeTemplate("TypeScript plugin loader", typeScriptLoaderTemplate, data)
	if err != nil {
		return err
	}
	return writeAtomic(options.Output, generated, 0o644)
}

func validateGoOptions(options *GoOptions) error {
	if options.Output == "" {
		return fmt.Errorf("output path for Go is required")
	}
	if !isIdentifier(options.Package) {
		return fmt.Errorf("invalid Go package %q", options.Package)
	}
	if options.RegistryImport == "" {
		return fmt.Errorf("registry import for Go is required")
	}
	if !isIdentifier(options.RegistryType) {
		return fmt.Errorf("invalid Go registry type %q", options.RegistryType)
	}
	if options.Function == "" {
		options.Function = "RegisterAll"
	}
	if !isIdentifier(options.Function) {
		return fmt.Errorf("invalid generated Go function %q", options.Function)
	}
	return nil
}

func validateTypeScriptOptions(options *TypeScriptOptions) error {
	if options.Output == "" {
		return fmt.Errorf("TypeScript output is required")
	}
	if options.RegistryImport == "" {
		return fmt.Errorf("TypeScript registry import is required")
	}
	if !isIdentifier(options.RegistryType) {
		return fmt.Errorf("invalid TypeScript registry type %q", options.RegistryType)
	}
	if options.Function == "" {
		options.Function = "registerAllPlugins"
	}
	if !isIdentifier(options.Function) {
		return fmt.Errorf("invalid generated TypeScript function %q", options.Function)
	}
	if options.ProjectedLibImport == "" {
		options.ProjectedLibImport = "#lib/gen/plugin-libs"
	}
	return nil
}

func executeCodeTemplate(name, source string, data any) ([]byte, error) {
	parsed, err := template.New(name).
		Funcs(template.FuncMap{"quote": strconv.Quote}).
		Option("missingkey=error").
		Parse(source)
	if err != nil {
		return nil, fmt.Errorf("parse %s template: %w", name, err)
	}

	var output strings.Builder
	if err := parsed.Execute(&output, data); err != nil {
		return nil, fmt.Errorf("execute %s template: %w", name, err)
	}
	return []byte(output.String()), nil
}

func frontendImportPath(plugin Plugin, outputDirectory, projectedLibImport string) (string, error) {
	entry := plugin.FrontendEntryPath()
	lib := plugin.FrontendLibDirectory()
	if lib != "" {
		relative, err := filepath.Rel(lib, entry)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative) {
			path := strings.TrimSuffix(projectedLibImport, "/") + "/" + plugin.Marker.Name + "/" + filepath.ToSlash(relative)
			return stripTypeScriptExtension(path), nil
		}
	}

	relative, err := filepath.Rel(outputDirectory, entry)
	if err != nil {
		return "", fmt.Errorf("find frontend import for plugin %q: %w", plugin.Marker.Name, err)
	}
	path := filepath.ToSlash(relative)
	path = stripTypeScriptExtension(path)
	if !strings.HasPrefix(path, ".") {
		path = "./" + path
	}
	return path, nil
}

func filterGoPlugins(plugins []Plugin) []Plugin {
	result := make([]Plugin, 0, len(plugins))
	for _, plugin := range plugins {
		if plugin.Marker.Go != nil {
			result = append(result, plugin)
		}
	}
	return result
}

func filterFrontendEntryPlugins(plugins []Plugin) []Plugin {
	result := make([]Plugin, 0, len(plugins))
	for _, plugin := range plugins {
		if plugin.Marker.Frontend != nil && plugin.Marker.Frontend.Entry != "" {
			result = append(result, plugin)
		}
	}
	return result
}

func goImportPath(directory string) (string, error) {
	moduleRoot, module, err := findModule(directory)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(moduleRoot, directory)
	if err != nil {
		return "", fmt.Errorf("find package path: %w", err)
	}
	if relative == "." {
		return module, nil
	}
	return strings.TrimSuffix(module, "/") + "/" + filepath.ToSlash(relative), nil
}

func findModule(start string) (string, string, error) {
	current, err := filepath.Abs(start)
	if err != nil {
		return "", "", err
	}
	for {
		goModPath := filepath.Join(current, "go.mod")
		contents, readErr := os.ReadFile(goModPath) // #nosec G304 -- Developer-selected workspace files.
		if readErr == nil {
			module := parseModulePath(string(contents))
			if module == "" {
				return "", "", fmt.Errorf("go.mod %q has no module directive", goModPath)
			}
			return current, module, nil
		}
		if !os.IsNotExist(readErr) {
			return "", "", readErr
		}
		parent := filepath.Dir(current)
		if parent == current {
			return "", "", fmt.Errorf("no go.mod found above %q", start)
		}
		current = parent
	}
}

func parseModulePath(contents string) string {
	for line := range strings.SplitSeq(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			return fields[1]
		}
	}
	return ""
}

var typeScriptExtension = regexp.MustCompile(`(?i)\.(?:[cm]?[jt]sx?)$`)

func stripTypeScriptExtension(path string) string {
	return typeScriptExtension.ReplaceAllString(path, "")
}
