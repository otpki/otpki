package pluginregistry

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"sync"
)

type ProtoOptions struct {
	BufPath         string
	Parallelism     int
	SharedWorkspace string
	Stdout          io.Writer
	Stderr          io.Writer
}

type protoResult struct {
	plugin string
	output []byte
	err    error
}

func GenerateProto(ctx context.Context, plugins []Plugin, options ProtoOptions) error {
	protoPlugins := make([]Plugin, 0, len(plugins))
	for _, plugin := range plugins {
		if plugin.Marker.Proto != nil {
			protoPlugins = append(protoPlugins, plugin)
		}
	}
	if len(protoPlugins) == 0 {
		return nil
	}
	if options.BufPath == "" {
		options.BufPath = "buf"
	}
	if options.Parallelism <= 0 {
		options.Parallelism = 1
	}
	if options.Parallelism > len(protoPlugins) {
		options.Parallelism = len(protoPlugins)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan Plugin)
	results := make(chan protoResult, len(protoPlugins))
	var workers sync.WaitGroup
	for worker := 0; worker < options.Parallelism; worker++ {
		workers.Go(func() {
			for plugin := range jobs {
				output, err := generatePluginProto(ctx, plugin, options)
				results <- protoResult{plugin: plugin.Marker.Name, output: output, err: err}
				if err != nil {
					cancel()
					return
				}
			}
		})
	}

	go func() {
		defer close(jobs)
		for _, plugin := range protoPlugins {
			select {
			case jobs <- plugin:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()

	var firstErr error
	for result := range results {
		writer := options.Stdout
		if result.err != nil {
			writer = options.Stderr
			if firstErr == nil {
				firstErr = result.err
			}
		}
		if writer != nil && len(result.output) != 0 {
			output := fmt.Appendf(nil, "[%s]\n", result.plugin)
			output = append(output, result.output...)
			if result.output[len(result.output)-1] != '\n' {
				output = append(output, '\n')
			}
			n, err := writer.Write(output)
			if err == nil && n != len(output) {
				err = io.ErrShortWrite
			}
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("write protobuf output for %s: %w", result.plugin, err)
				}
				cancel()
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func generatePluginProto(ctx context.Context, plugin Plugin, options ProtoOptions) ([]byte, error) {
	protoDirectory := plugin.ProtoDirectory()
	template := filepath.FromSlash(plugin.Marker.Proto.Template)
	arguments := []string{"generate", "--template", template}
	commandDirectory := protoDirectory

	var workspace *preparedBufWorkspace
	cleanupWorkspace := true
	if options.SharedWorkspace != "" {
		var err error
		workspace, err = prepareBufWorkspace(plugin, options.SharedWorkspace)
		if err != nil {
			return nil, err
		}
		defer func() {
			if cleanupWorkspace {
				_ = workspace.Close()
			}
		}()

		// Run from the repository-local temporary workspace. Buf target paths are
		// workspace-relative, and Aqua can still discover the repository config by
		// walking up from this directory. --output preserves the plugin template's
		// relative out paths as though generation started in protoDirectory.
		commandDirectory = workspace.Root
		arguments = []string{
			"generate",
			".",
			"--config", workspace.ConfigPath,
			"--template", workspace.TemplatePath,
			"--output", protoDirectory,
		}
		for _, protoFile := range workspace.PluginProtoFiles {
			arguments = append(arguments, "--path", protoFile)
		}
	}

	command := exec.CommandContext(ctx, options.BufPath, arguments...) // #nosec G204 -- The developer explicitly selects the local Buf executable and arguments.
	command.Dir = commandDirectory
	var output bytes.Buffer
	command.Stdout = &output
	command.Stderr = &output
	if err := command.Run(); err != nil {
		if workspace != nil {
			cleanupWorkspace = false
			return output.Bytes(), fmt.Errorf(
				"generate protobuf for plugin %q using temporary workspace %q: %w",
				plugin.Marker.Name,
				workspace.Root,
				err,
			)
		}
		return output.Bytes(), fmt.Errorf("generate protobuf for plugin %q: %w", plugin.Marker.Name, err)
	}
	return output.Bytes(), nil
}
