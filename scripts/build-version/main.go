// Command build-version resolves a release tag or the project's dev version
// before injecting it into both sides of the Agent handshake.
package main

import (
	"fmt"
	"os"

	"github.com/suaniao-tech/opsx/internal/version"
)

func main() {
	raw := version.Version
	if len(os.Args) > 1 && os.Args[1] != "" {
		raw = os.Args[1]
	}
	v, err := version.Normalize(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(v)
}
