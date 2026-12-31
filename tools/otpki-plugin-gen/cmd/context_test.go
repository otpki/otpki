package cmd

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestCommandPropagatesExecutionContextToProtoGeneration(t *testing.T) {
	root := createRepositoryFixture(t)
	configPath := filepath.Join(root, ".otpki-plugin-gen.yaml")
	writeTestFile(t, configPath, "{}\n")
	pluginRoot := filepath.Join(root, "plugins", "example")
	writeTestFile(t, filepath.Join(pluginRoot, ".otpki-plugin"), "name: example\ngo: {}\nproto:\n  directory: ./proto\n")
	writeTestFile(t, filepath.Join(pluginRoot, "proto", "buf.yaml"), "version: v2\n")
	writeTestFile(t, filepath.Join(pluginRoot, "proto", "buf.gen.yaml"), "version: v2\n")

	type key struct{}
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), key{}, "caller"), time.Minute)
	defer cancel()
	command := NewRootCommand()
	command.SetOut(&bytes.Buffer{})
	command.SetErr(&bytes.Buffer{})
	command.SetArgs([]string{"--root", root, "--config", configPath, "--proto", "--buf", filepath.Join(root, "must-not-execute")})
	cancel()
	if err := command.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caller cancellation from proto generation, got %v", err)
	}
	if command.Context() != ctx || command.Context().Value(key{}) != "caller" {
		t.Fatal("command lost the caller's execution context")
	}
	deadline, ok := command.Context().Deadline()
	wantDeadline, _ := ctx.Deadline()
	if !ok || !deadline.Equal(wantDeadline) {
		t.Fatal("command lost the caller's deadline")
	}
}
