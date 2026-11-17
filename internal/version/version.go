package version

// Version is the current version of opsx, injected at build time via ldflags.
// Example: go build -ldflags "-X github.com/suaniao-tech/opsx/internal/version.Version=0.1.0"
var Version = "0.1.0-dev"
