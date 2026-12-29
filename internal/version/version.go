package version

import "fmt"

// Version, Commit, and BuildDate are injected at build time via -ldflags.
// Example:
//   go build -ldflags "-X github.com/suaniao-tech/opsx/internal/version.Version=0.1.0 \
//                      -X github.com/suaniao-tech/opsx/internal/version.Commit=$(git rev-parse --short HEAD) \
//                      -X github.com/suaniao-tech/opsx/internal/version.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
var (
	Version   = "0.1.0-dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Full returns a human-readable version string including commit and build date
// when injected at build time.
func Full() string {
	if Commit == "" || Commit == "unknown" {
		return Version
	}
	if BuildDate == "" || BuildDate == "unknown" {
		return fmt.Sprintf("%s (%s)", Version, Commit)
	}
	return fmt.Sprintf("%s (%s, %s)", Version, Commit, BuildDate)
}
