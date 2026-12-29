// Command recheck recalculates the test vectors of the peer specifications
// from the text of the specifications, and reports every difference.
//
// Inputs: ../PEER_SPEC.md, ../PEER_GROUPS_SPEC.md, ../PEER_NETWORK_SPEC.md and
// ../vectors/*.json, read from the directory given to run (the default is "..").
// Outputs: one line per vector on standard output, then the version and counts
// of each file, then `differences: N`. The process exits with 1 on any
// difference or error. Errors go to standard error through log/slog.
// It calls crypto.go, vectors.go, peer.go, network.go and groups.go.
package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// docDir is the directory that holds the specifications and the vectors folder.
const docDir = ".."

// suite describes one specification and its vector file.
type suite struct {
	spec    string
	json    string
	names   []string
	calc    func(name string) calculator
	invalid func(w io.Writer, file string, vf *vectorFile) (int, error)
}

// recalculatedSuites lists the suites that this program recalculates.
func recalculatedSuites() []suite {
	return []suite{
		{spec: "PEER_SPEC.md", json: "peer.json", names: peerNames, calc: peerCalculator},
		{spec: "PEER_NETWORK_SPEC.md", json: "network.json", names: networkNames, calc: networkCalculator},
	}
}

// suites lists the three specifications in the order of the output.
func suites() []suite {
	// groups.json is not recalculated yet. The run fails for it, so that no
	// result can pass without checking the group vectors and invalid examples.
	return append(recalculatedSuites(), suite{spec: "PEER_GROUPS_SPEC.md", json: "groups.json"})
}

// specVersionPattern matches the header row of a specification: `| Specification version | N |`.
var specVersionPattern = regexp.MustCompile(`^\| Specification version \| (\d+) \|\s*$`)

// specVersion reads the version from the header table of a specification.
func specVersion(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open specification: %w", err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := specVersionPattern.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		v, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, fmt.Errorf("version of %s: %w", filepath.Base(path), err)
		}
		return v, nil
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("read specification: %w", err)
	}
	return 0, fmt.Errorf("no specification version in %s", filepath.Base(path))
}

// checkVersion requires the same version in the specification and the JSON file, and 1 or 2.
func checkVersion(specVer, jsonVer int) error {
	if specVer != jsonVer {
		return fmt.Errorf("specification version %d differs from vector version %d", specVer, jsonVer)
	}
	if specVer != 1 && specVer != 2 {
		return fmt.Errorf("version %d is not supported; the recheck knows versions 1 and 2", specVer)
	}
	return nil
}

// run checks every suite under dir and returns the number of differences.
func run(w io.Writer, dir string) (int, error) {
	return runSuites(w, dir, suites())
}

// runSuites checks the given suites under dir and returns the number of differences.
func runSuites(w io.Writer, dir string, list []suite) (int, error) {
	total := 0
	for _, s := range list {
		if s.calc == nil {
			return total, fmt.Errorf("%s: recalculation is not implemented yet", s.json)
		}
		specVer, err := specVersion(filepath.Join(dir, s.spec))
		if err != nil {
			return total, err
		}
		vf, err := readVectorFile(filepath.Join(dir, "vectors", s.json))
		if err != nil {
			return total, err
		}
		if err := checkVersion(specVer, vf.Version); err != nil {
			return total, fmt.Errorf("%s: %w", s.json, err)
		}
		fmt.Fprintf(w, "%s version %d matches %s version %d\n", s.spec, specVer, s.json, vf.Version)

		diffs, err := checkValid(w, s.json, vf, s.names, s.calc)
		if err != nil {
			return total, err
		}
		total += diffs
		if len(vf.Invalid) > 0 {
			if s.invalid == nil {
				for _, inv := range vf.Invalid {
					fmt.Fprintf(w, "%s %s NO CHECK\n", s.json, inv.Name)
					total++
				}
			} else {
				n, err := s.invalid(w, s.json, vf)
				if err != nil {
					return total, err
				}
				total += n
			}
		}
		fmt.Fprintf(w, "%s version %d vectors %d invalid %d\n", s.json, vf.Version, len(vf.Vectors), len(vf.Invalid))
	}
	fmt.Fprintf(w, "differences: %d\n", total)
	return total, nil
}

func main() {
	diffs, err := run(os.Stdout, docDir)
	if err != nil {
		slog.Error("recheck failed", "error", err)
		os.Exit(1)
	}
	if diffs > 0 {
		os.Exit(1)
	}
}
