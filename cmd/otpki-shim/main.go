//go:build linux && shim

package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// these files are copied into this package by the Docker build before the
// launcher itself is compiled

//go:embed payloads/otpki-musl
var muslPayload []byte

//go:embed payloads/otpki-glibc
var glibcPayload []byte

const (
	libcAuto  = "auto"
	libcMusl  = "musl"
	libcGlibc = "glibc"
)

func main() {
	// OTPKI_LIBC can force a payload, while the default "auto" mode
	// tries to detect the libc available
	libc, err := selectLibc()
	if err != nil {
		fatal(err)
	}

	// musl is the default because it's fully static
	// glibc is only needed when loading objects that need it
	payload := muslPayload
	if libc == libcGlibc {
		payload = glibcPayload
	}

	if os.Getenv("OTPKI_SHIM_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "otpki shim: arch=%s libc=%s\n", runtime.GOARCH, libc)
	}

	// execPayload replaces this launcher process with the payload process
	// this means a successful exec never returns
	if err := execPayload("otpki-"+libc, payload); err != nil {
		fatal(err)
	}
}

func selectLibc() (string, error) {
	requested := strings.ToLower(strings.TrimSpace(os.Getenv("OTPKI_LIBC")))
	if requested == "" {
		requested = libcAuto
	}

	switch requested {
	case libcMusl, libcGlibc:
		return requested, nil
	case libcAuto:
		return detectLibc(), nil
	default:
		return "", fmt.Errorf("invalid OTPKI_LIBC=%q; expected auto, musl, or glibc", requested)
	}
}

func detectLibc() string {
	// Alpine is musl-native even when a glibc compatibility layer is present
	if exists("/etc/alpine-release") {
		return libcMusl
	}

	// Prefer glibc only when its native ELF interpreter is present. This makes
	// a copied otpki binary automatically use its glibc payload on Debian,
	// Ubuntu, RHEL, distroless-glibc, etc.
	for _, path := range glibcLoaders() {
		if exists(path) {
			return libcGlibc
		}
	}

	return libcMusl // default/fallback
}

func glibcLoaders() []string {
	switch runtime.GOARCH {
	case "amd64":
		return []string{
			"/lib64/ld-linux-x86-64.so.2",
			"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
		}
	case "arm64":
		return []string{
			"/lib/ld-linux-aarch64.so.1",
			"/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
		}
	default:
		return nil // fallback to musl
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func execPayload(name string, payload []byte) error {
	// prefer memfd because it lets us execute the embedded payload directly from
	// anonymous RAM-backed storage without creating a persistent filesystem file
	// if memfd is unavailable or unusable in this environment, fall back to a
	// short-lived executable in the system tmp directory
	if err := execPayloadFromMemfd(name, payload); err == nil {
		// unix.Exec replaces the current process on success, so this return is only
		// defensive, it should not be reached under normal operation.
		return nil
	} else if os.Getenv("OTPKI_SHIM_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "otpki shim: memfd path unavailable: %v; using temp-file fallback\n", err)
	}

	return execPayloadFromTempFile(name, payload)
}

func execPayloadFromMemfd(name string, payload []byte) error {
	// get a file descriptor from the OS (will be backed by memory)
	fd, err := createExecutableMemfd(name)
	if err != nil {
		return fmt.Errorf("create memfd: %w", err)
	}
	defer unix.Close(fd)

	// memfd_create starts with a zero-length file. pre-sizing it makes the final
	// size explicit up front rather than relying on successive writes to grow the
	// file
	if err := unix.Ftruncate(fd, int64(len(payload))); err != nil {
		return fmt.Errorf("size memfd: %w", err)
	}

	// the payload starts as a Go []byte in user memory, so unix write is the direct
	// path into the memfd
	if err := writeAllFD(fd, payload); err != nil {
		return fmt.Errorf("write memfd payload: %w", err)
	}

	// do not create the memfd with MFD_CLOEXEC (close-on-exec). we execute it through the
	// /proc/self/fd/<fd> path, so the descriptor must remain open while we load it
	path := "/proc/self/fd/" + strconv.Itoa(fd)
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("access memfd through %s: %w", path, err)
	}

	// preserve argv[0] from the shim so callers see the same program name after
	// the process is replaced. forward all remaining arguments and the
	// environment unchanged.
	argv := append([]string{os.Args[0]}, os.Args[1:]...)
	if err := unix.Exec(path, argv, os.Environ()); err != nil {
		return fmt.Errorf("exec embedded %s payload from memfd: %w", name, err)
	}

	return nil
}

func createExecutableMemfd(name string) (int, error) {
	// MFD_EXEC explicitly requests an executable memfd (in memory file descriptor).
	fd, err := unix.MemfdCreate(name, unix.MFD_EXEC)
	if err == nil {
		return fd, nil
	}

	// older kernels predate MFD_EXEC and reject unknown memfd flags with EINVAL
	// on those kernels, executable memfds were the default, so retry without MFD_EXEC
	// for backward compatibility
	if errors.Is(err, unix.EINVAL) {
		return unix.MemfdCreate(name, 0)
	}

	return -1, err
}

func execPayloadFromTempFile(name string, payload []byte) error {
	// os.CreateTemp uses $TMPDIR when set and otherwise the platform temp
	// directory. the Docker scratch image must therefore provide a writable temp
	// directory
	f, err := os.CreateTemp("", ".otpki-*")
	if err != nil {
		return fmt.Errorf("create fallback executable: %w", err)
	}
	path := f.Name()

	// remove the temporary path if exec fails and this function returns. if
	// exec succeeds, the process is replaced and Go defers do not run
	defer f.Close()
	defer os.Remove(path)

	// the temporary copy must be executable by this user before unix.Exec can load it
	if err := f.Chmod(0o700); err != nil {
		return fmt.Errorf("chmod fallback executable: %w", err)
	}

	// os.File.Write can legally return a short write, so io.Copy from a bytes
	// reader would add machinery without eliminating that possibility
	if err := writeAllFile(f, payload); err != nil {
		return fmt.Errorf("write fallback executable: %w", err)
	}

	// close before exec
	if err := f.Close(); err != nil {
		return fmt.Errorf("close fallback executable: %w", err)
	}

	// pass through args like memfd path
	argv := append([]string{os.Args[0]}, os.Args[1:]...)
	// replace process with child
	if err := unix.Exec(path, argv, os.Environ()); err != nil {
		return fmt.Errorf("exec fallback %s payload: %w", name, err)
	}

	return nil
}

func writeAllFD(fd int, data []byte) error {
	// write may write fewer bytes than requested even without returning an
	// error. Keep advancing through the slice until the entire embedded payload
	// has been copied into the memfd.
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if err != nil {
			return err
		}
		if n == 0 {
			// a zero-byte successful write would otherwise leave data unchanged and
			// spin forever, so treat it as a short write.
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writeAllFile(f *os.File, data []byte) error {
	// mirror writeAllFD for the fallback os.File. this keeps short-write handling
	// explicit and guarantees that exec is attempted only after every payload
	// byte has reached the temporary file
	for len(data) > 0 {
		n, err := f.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func fatal(err error) {
	if err == nil {
		err = errors.New("unknown launcher error")
	}
	fmt.Fprintln(os.Stderr, "otpki shim:", err)
	os.Exit(127)
}
