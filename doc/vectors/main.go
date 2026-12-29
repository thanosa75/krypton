// Command vectors writes peer.json, the test vectors of doc/PEER_SPEC.md, to the
// current directory. Run it with `go run .` after a change to the specification.
//
// Inputs: none. Output: peer.json, written with mode 0600.
package main

import (
	"fmt"
	"log/slog"
	"os"
)

const outputPath = "peer.json"

func main() {
	if err := run(outputPath); err != nil {
		slog.Error("generate test vectors", "path", outputPath, "err", err)
		os.Exit(1)
	}
}

// run generates the vectors and writes them to path.
func run(path string) error {
	data, err := generate()
	if err != nil {
		return fmt.Errorf("generate: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
