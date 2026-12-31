package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/samber/oops"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n\n", err)
		printUsage(os.Stderr)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 2 {
		return oops.Errorf("expected an input directory and output directory")
	}

	inputDir, err := filepath.Abs(filepath.Clean(args[0]))
	if err != nil {
		return oops.Errorf("resolve input directory %q: %w", args[0], err)
	}
	outputDir, err := filepath.Abs(filepath.Clean(args[1]))
	if err != nil {
		return oops.Errorf("resolve output directory %q: %w", args[1], err)
	}

	pbFiles, err := findPBFiles(inputDir)
	if err != nil {
		return err
	}

	if len(pbFiles) == 0 {
		return oops.Errorf("no *_pb.js files found beneath %q", inputDir)
	}

	imports := make([]string, 0, len(pbFiles))
	fileDescriptors := make([]string, 0, len(pbFiles))

	for i, file := range pbFiles {
		importPath, err := relativeImportPath(outputDir, file)
		if err != nil {
			return err
		}

		imports = append(
			imports,
			fmt.Sprintf("import * as mod%d from '%s';", i, importPath),
		)

		fileDescriptors = append(
			fileDescriptors,
			fmt.Sprintf(
				"...Object.entries(mod%d).filter(([k]) => k.startsWith('file_')).map(([, v]) => v)",
				i,
			),
		)
	}

	importBlock := strings.Join(imports, "\n")
	descriptorBlock := strings.Join(fileDescriptors, ",\n  ")
	//
	//	tsCode := fmt.Sprintf(`import { createRegistry, type Registry } from '@bufbuild/protobuf';
	//
	// %s
	//
	// const fileDescs = [
	//  %s
	// ];
	//
	// export const registry: Registry = createRegistry(...fileDescs);
	// `, importBlock, descriptorBlock)

	// @ts-nocheck — descriptor unions from hundreds of generated modules exceed
	// TypeScript's union complexity limit; registry.d.ts carries the real types.
	jsCode := fmt.Sprintf(`// @ts-nocheck
import { createRegistry } from '@bufbuild/protobuf';
import * as wkt from '@bufbuild/protobuf/wkt';

%s

const fileDescs = [
  ...Object.entries(wkt).filter(([k]) => k.startsWith('file_')).map(([, v]) => v),
  %s
];

export const registry = createRegistry(...fileDescs);
`, importBlock, descriptorBlock)

	dtsCode := `import type { Registry } from '@bufbuild/protobuf';

export declare const registry: Registry;
`

	outputs := []struct {
		name     string
		contents string
	}{
		//{
		//	name:     filepath.Join(outputDir, "registry.ts"),
		//	contents: tsCode,
		// },
		{
			name:     filepath.Join(outputDir, "registry.js"),
			contents: jsCode,
		},
		{
			name:     filepath.Join(outputDir, "registry.d.ts"),
			contents: dtsCode,
		},
	}

	for _, output := range outputs {
		if err := writeFile(output.name, output.contents); err != nil {
			return err
		}
	}

	return nil
}

func findPBFiles(root string) ([]string, error) {
	info, err := os.Stat(root) // #nosec G703 -- Workspace traversal intentionally follows developer-selected symlinks.
	if err != nil {
		return nil, oops.Errorf("stat input directory %q: %w", root, err)
	}

	if !info.IsDir() {
		return nil, oops.Errorf("input path %q is not a directory", root)
	}

	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, oops.Errorf("resolve input directory %q: %w", root, err)
	}

	files := make([]string, 0)
	visited := make(map[string]struct{})
	if err := walkPBFiles(absoluteRoot, visited, &files); err != nil {
		return nil, oops.Errorf("walk input directory %q: %w", root, err)
	}

	sort.Slice(files, func(i, j int) bool {
		return filepath.ToSlash(files[i]) < filepath.ToSlash(files[j])
	})

	return files, nil
}

func relativeImportPath(outputDir, sourceFile string) (string, error) {
	relativePath, err := filepath.Rel(outputDir, sourceFile)
	if err != nil {
		return "", oops.Errorf(
			"calculate import path from %q to %q: %w",
			outputDir,
			sourceFile,
			err,
		)
	}

	importPath := filepath.ToSlash(relativePath)

	if !strings.HasPrefix(importPath, ".") {
		importPath = "./" + importPath
	}

	return importPath, nil
}

func writeFile(name, contents string) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil { // #nosec G301 -- Generated sources use standard project permissions.
		return oops.Errorf("create directory for %q: %w", name, err)
	}

	if err := os.WriteFile(name, []byte(contents), 0o644); err != nil { // #nosec G306 -- Generated sources use standard project permissions.
		return oops.Errorf("write %q: %w", name, err)
	}

	return nil
}

func printUsage(out *os.File) {
	_, _ = fmt.Fprintf(out, `Usage:
  generate-es-registry <input-dir> <output-dir>

Arguments:
  input-dir
        Directory recursively searched for generated *_pb.js files.

  output-dir
        Directory where registry.ts, registry.js, and registry.d.ts
        will be written.

Example:
  generate-es-registry es/gen/public es/gen
`)
}

// walkPBFiles follows directory symlinks while retaining the symlinked path in
// the generated import. Plugin frontend libraries are projected into the UI
// tree as symlinks during development, and their generated descriptors must be
// included in the application-wide protobuf registry for google.protobuf.Any.
func walkPBFiles(directory string, visited map[string]struct{}, files *[]string) error {
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return err
	}
	if _, exists := visited[resolved]; exists {
		return nil
	}
	visited[resolved] = struct{}{}

	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(directory, entry.Name())
		info, err := os.Stat(path) // #nosec G703 -- Workspace traversal intentionally follows developer-selected symlinks.
		if err != nil {
			return err
		}
		if info.IsDir() {
			if err := walkPBFiles(path, visited, files); err != nil {
				return err
			}
			continue
		}
		if strings.HasSuffix(entry.Name(), "_pb.js") {
			*files = append(*files, filepath.Clean(path))
		}
	}
	return nil
}
