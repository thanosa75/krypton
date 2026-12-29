package main

// vectors.go reads the vector files and compares each calculated value with
// the committed one. Inputs: the JSON files in doc/vectors, the expected vector
// names of each file (from the specifications) and a calculator per name.
// Outputs: one line per vector on an io.Writer, and the number of differences.
// It calls the calculators of peer.go, network.go and groups.go.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// vectorFile is the JSON layout of doc/vectors/*.json.
type vectorFile struct {
	Spec    string         `json:"spec"`
	Version int            `json:"version"`
	Vectors []vectorEntry  `json:"vectors"`
	Invalid []invalidEntry `json:"invalid,omitempty"`
	// values holds the calculated output of each vector, for inputs that name one.
	values map[string][]byte
}

// namedHex is one input of a vector or of an invalid example.
type namedHex struct {
	Name string `json:"name"`
	Hex  string `json:"hex,omitempty"`
	// Vector names another vector, whose output is the value.
	Vector string `json:"vector,omitempty"`
}

// vectorEntry is one valid vector.
type vectorEntry struct {
	Name   string     `json:"name"`
	Inputs []namedHex `json:"inputs"`
	Output string     `json:"output"`
}

// invalidEntry is one invalid example. Its rule is the expected refusal.
type invalidEntry struct {
	Name   string     `json:"name"`
	Rule   string     `json:"rule"`
	Inputs []namedHex `json:"inputs"`
}

// inputs maps an input name to its bytes.
type inputs map[string][]byte

// calculator computes the output of one vector from its inputs.
type calculator func(in inputs) ([]byte, error)

// decodeInputs converts the named hex inputs. A duplicate name or bad hex is an error.
func decodeInputs(list []namedHex) (inputs, error) {
	return resolveInputs(list, nil)
}

// resolveInputs is decodeInputs with the calculated values of other vectors.
func resolveInputs(list []namedHex, values map[string][]byte) (inputs, error) {
	out := make(inputs, len(list))
	for _, item := range list {
		if _, dup := out[item.Name]; dup {
			return nil, fmt.Errorf("input %q given twice", item.Name)
		}
		b, err := hex.DecodeString(item.Hex)
		if err != nil {
			return nil, fmt.Errorf("input %q: %w", item.Name, err)
		}
		if item.Vector != "" {
			value, ok := values[item.Vector]
			if !ok || item.Hex != "" {
				return nil, fmt.Errorf("input %q: no value of vector %q, or hex given as well", item.Name, item.Vector)
			}
			b = value
		}
		out[item.Name] = b
	}
	return out, nil
}

// get returns an input of the wanted length. A missing input or a wrong length is an error.
func (in inputs) get(name string, length int) ([]byte, error) {
	b, ok := in[name]
	if !ok {
		return nil, fmt.Errorf("input %q missing", name)
	}
	if length >= 0 && len(b) != length {
		return nil, fmt.Errorf("input %q has %d bytes, want %d", name, len(b), length)
	}
	return b, nil
}

// shortHex prints a value for a result line. Values longer than 32 bytes are
// shortened to their first 32 bytes, with the length and the SHA-256 of the whole value.
func shortHex(b []byte) string {
	if len(b) <= 32 {
		return hex.EncodeToString(b)
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%s... (length %d, sha256 %s)", hex.EncodeToString(b[:32]), len(b), hex.EncodeToString(sum[:]))
}

// readFile reads a file without leaving its directory.
func readFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	return raw, nil
}

// emit writes one line of the report. A write error is kept by the writer of
// runSuites, which returns it at the end of the run.
func emit(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// readVectorFile reads and parses one vector file. An unknown field is an error.
func readVectorFile(path string) (*vectorFile, error) {
	raw, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("read vectors: %w", err)
	}
	var vf vectorFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&vf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &vf, nil
}

// checkValid compares the valid vectors of one file with the expected names in
// their expected order. Each mismatch is written as one line and counted.
func checkValid(w io.Writer, file string, vf *vectorFile, names []string, calc func(string) calculator) (int, error) {
	byName := make(map[string][]vectorEntry, len(vf.Vectors))
	for _, v := range vf.Vectors {
		byName[v.Name] = append(byName[v.Name], v)
	}
	diffs := 0
	vf.values = make(map[string][]byte, len(names))
	for _, name := range names {
		entries := byName[name]
		delete(byName, name)
		switch len(entries) {
		case 0:
			emit(w, "%s %s MISSING\n", file, name)
			diffs++
			continue
		case 1:
		default:
			emit(w, "%s %s DUPLICATE count %d\n", file, name, len(entries))
			diffs++
			continue
		}
		n, err := checkOne(w, file, entries[0], calc(name), vf.values)
		if err != nil {
			return diffs, err
		}
		diffs += n
	}
	for name := range byName {
		emit(w, "%s %s UNKNOWN\n", file, name)
		diffs++
	}
	return diffs, nil
}

// checkOne calculates one vector and writes its line. It returns 1 for a difference.
// It adds the calculated value to values, if given.
func checkOne(w io.Writer, file string, v vectorEntry, f calculator, values ...map[string][]byte) (int, error) {
	var known map[string][]byte
	if len(values) > 0 {
		known = values[0]
	}
	if f == nil {
		emit(w, "%s %s ERROR no calculator\n", file, v.Name)
		return 1, nil
	}
	in, err := resolveInputs(v.Inputs, known)
	if err != nil {
		emit(w, "%s %s ERROR %v\n", file, v.Name, err)
		return 1, nil
	}
	expected, err := hex.DecodeString(v.Output)
	if err != nil {
		emit(w, "%s %s ERROR output: %v\n", file, v.Name, err)
		return 1, nil
	}
	calculated, err := f(in)
	if err != nil {
		emit(w, "%s %s ERROR %v\n", file, v.Name, err)
		return 1, nil
	}
	if known != nil {
		known[v.Name] = calculated
	}
	if bytes.Equal(calculated, expected) {
		emit(w, "%s %s ok\n", file, v.Name)
		return 0, nil
	}
	emit(w, "%s %s DIFFERENT expected %s calculated %s\n", file, v.Name, shortHex(expected), shortHex(calculated))
	return 1, nil
}
