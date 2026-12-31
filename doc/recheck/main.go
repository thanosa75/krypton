// Command recheck recalculates the test vectors of the peer specifications
// from the text of the specifications, and reports every difference.
//
// Inputs: ../PEER_SPEC.md, ../PEER_GROUPS_SPEC.md, ../PEER_NETWORK_SPEC.md and
// ../vectors/*.json, read from the directory given to run (the default is "..").
// Outputs: one line per vector on standard output, then the version and counts
// of each file, then `differences: N`. The process exits with 1 on any
// difference or error. Errors go to standard error through log/slog.
// It calls crypto.go, vectors.go, peer.go, network.go, groups.go and rules.go.
package main

import (
	"bufio"
	"bytes"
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
	calc    func(name string, version int) calculator
	invalid func(w io.Writer, file string, vf *vectorFile) (int, error)
	// most is the highest specification version that this program knows.
	most int
}

// anyVersion adapts the calculators that do not depend on the version.
func anyVersion(f func(name string) calculator) func(string, int) calculator {
	return func(name string, _ int) calculator { return f(name) }
}

// suites lists the three specifications in the order of the output.
func suites() []suite {
	return []suite{
		{spec: "PEER_SPEC.md", json: "peer.json", names: peerNames, calc: anyVersion(peerCalculator), most: 2},
		{spec: "PEER_NETWORK_SPEC.md", json: "network.json", names: networkNames, calc: anyVersion(networkCalculator), most: 4},
		{spec: "PEER_GROUPS_SPEC.md", json: "groups.json", names: groupNames, calc: groupCalculator, invalid: checkInvalid, most: 3},
	}
}

// specVersionPattern matches the header row of a specification: `| Specification version | N |`.
var specVersionPattern = regexp.MustCompile(`^\| Specification version \| (\d+) \|\s*$`)

// specVersion reads the version from the header table of a specification.
func specVersion(path string) (int, error) {
	raw, err := readFile(path)
	if err != nil {
		return 0, fmt.Errorf("specification: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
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

// checkVersion requires the same version in the specification and the JSON file, and a
// version from 1 to most, the highest version that this program knows for the specification.
// Versions 3 and 4 of the network specification and version 3 of the group specification
// changed no calculation that this program makes.
func checkVersion(specVer, jsonVer, most int) error {
	if specVer != jsonVer {
		return fmt.Errorf("specification version %d differs from vector version %d", specVer, jsonVer)
	}
	if specVer < 1 || specVer > most {
		return fmt.Errorf("version %d is not supported; the recheck knows versions 1 to %d", specVer, most)
	}
	return nil
}

// reportWriter keeps the first write error.
type reportWriter struct {
	w   io.Writer
	err error
}

func (r *reportWriter) Write(p []byte) (int, error) {
	n, err := r.w.Write(p)
	if r.err == nil {
		r.err = err
	}
	return n, err
}

// run checks every suite under dir and returns the number of differences.
func run(out io.Writer, dir string) (int, error) {
	w := &reportWriter{w: out}
	total := 0
	for _, s := range suites() {
		specVer, err := specVersion(filepath.Join(dir, s.spec))
		if err != nil {
			return total, err
		}
		vf, err := readVectorFile(filepath.Join(dir, "vectors", s.json))
		if err != nil {
			return total, err
		}
		if err := checkVersion(specVer, vf.Version, s.most); err != nil {
			return total, fmt.Errorf("%s: %w", s.json, err)
		}
		emit(w, "%s version %d matches %s version %d\n", s.spec, specVer, s.json, vf.Version)

		calc := func(name string) calculator { return s.calc(name, vf.Version) }
		diffs, err := checkValid(w, s.json, vf, s.names, calc)
		if err != nil {
			return total, err
		}
		total += diffs
		if len(vf.Invalid) > 0 {
			if s.invalid == nil {
				for _, inv := range vf.Invalid {
					emit(w, "%s %s NO CHECK\n", s.json, inv.Name)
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
		emit(w, "%s version %d vectors %d invalid %d\n", s.json, vf.Version, len(vf.Vectors), len(vf.Invalid))
	}
	emit(w, "differences: %d\n", total)
	if w.err != nil {
		return total, fmt.Errorf("write report: %w", w.err)
	}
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
