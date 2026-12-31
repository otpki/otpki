package version

type Service interface {
	// Version reports the version stamped into the binary at build time.
	Version() string
}
