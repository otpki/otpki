package pluginregistry

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"runtime"
	"testing"
)

type failingProtoWriter struct{ err error }

func (w failingProtoWriter) Write([]byte) (int, error) { return 0, w.err }

func TestGenerateProtoReturnsOutputError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell script")
	}
	root := createFixture(t)
	plugins, err := Discover(filepath.Join(root, "plugins"))
	if err != nil {
		t.Fatal(err)
	}
	fakeBuf := filepath.Join(root, "fake-buf.sh")
	writeFile(t, fakeBuf, "#!/bin/sh\nprintf 'generated\\n'\n", 0o755)
	for _, tc := range []struct {
		name     string
		writeErr error
		want     error
	}{
		{name: "writer error", writeErr: io.ErrClosedPipe, want: io.ErrClosedPipe},
		{name: "short write", want: io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := GenerateProto(context.Background(), plugins, ProtoOptions{BufPath: fakeBuf, Parallelism: 2, Stdout: failingProtoWriter{err: tc.writeErr}})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want output error %v", err, tc.want)
			}
		})
	}
}
