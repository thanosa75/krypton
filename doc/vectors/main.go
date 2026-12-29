// Command vectors writes peer.json, the test vectors of doc/PEER_SPEC.md, and
// network.json, the test vectors of doc/PEER_NETWORK_SPEC.md, to the current
// directory. Run it with `go run .` after a change to either specification.
//
// Inputs: none. Outputs: peer.json and network.json, each written with mode 0600.
package main

import (
	"fmt"
	"log/slog"
	"os"
)

const (
	outputPath  = "peer.json"
	networkPath = "network.json"
)

func main() {
	outputs := []struct {
		path string
		gen  func() ([]byte, error)
	}{
		{outputPath, generate},
		{networkPath, generateNetwork},
	}
	for _, o := range outputs {
		if err := run(o.path, o.gen); err != nil {
			slog.Error("generate test vectors", "path", o.path, "err", err)
			os.Exit(1)
		}
	}
}

// run generates a document with gen and writes it to path.
func run(path string, gen func() ([]byte, error)) error {
	data, err := gen()
	if err != nil {
		return fmt.Errorf("generate: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
