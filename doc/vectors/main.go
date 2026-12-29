// Command vectors writes the test vectors of the specifications to the current
// directory: peer.json, from doc/PEER_SPEC.md, groups.json, from
// doc/PEER_GROUPS_SPEC.md, and network.json, from doc/PEER_NETWORK_SPEC.md. Run
// it with `go run .` after a change to any of them.
//
// Inputs: none. Outputs: the files of outputs(), written with mode 0600.
package main

import (
	"fmt"
	"log/slog"
	"os"
)

const (
	outputPath       = "peer.json"
	groupsOutputPath = "groups.json"
	networkPath      = "network.json"
)

// output is one generated file: its path and the function that makes its bytes.
type output struct {
	path     string
	generate func() ([]byte, error)
}

// outputs lists the files that the command writes, in the order it writes them.
func outputs() []output {
	return []output{
		{path: outputPath, generate: generate},
		{path: groupsOutputPath, generate: generateGroups},
		{path: networkPath, generate: generateNetwork},
	}
}

func main() {
	for _, o := range outputs() {
		if err := run(o); err != nil {
			slog.Error("generate test vectors", "path", o.path, "err", err)
			os.Exit(1)
		}
	}
}

// run generates the bytes of o and writes them to o.path.
func run(o output) error {
	data, err := o.generate()
	if err != nil {
		return fmt.Errorf("generate: %w", err)
	}
	if err := os.WriteFile(o.path, data, 0o600); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}
