package main

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// copyDocs copies the specifications and the vector files that run reads into a
// new temporary directory, and returns its path. Each test then changes its copy.
func copyDocs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "vectors"), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	for _, f := range []string{"PEER_SPEC.md", "PEER_NETWORK_SPEC.md", "PEER_GROUPS_SPEC.md"} {
		copyFile(t, filepath.Join("..", f), filepath.Join(dir, f))
	}
	for _, f := range []string{"peer.json", "network.json", "groups.json"} {
		copyFile(t, filepath.Join("..", "vectors", f), filepath.Join(dir, "vectors", f))
	}
	return dir
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	raw, err := readFile(from)
	if err != nil {
		t.Fatalf("read %s: %v", from, err)
	}
	if err := writeFile(to, raw); err != nil {
		t.Fatalf("write %s: %v", to, err)
	}
}

// writeFile writes a file without leaving its directory.
func writeFile(path string, data []byte) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return root.WriteFile(filepath.Base(path), data, 0o600)
}

// editVectors reads a copied vector file, lets the function change it, and writes it back.
func editVectors(t *testing.T, dir, file string, change func(vf *vectorFile)) {
	t.Helper()
	path := filepath.Join(dir, "vectors", file)
	vf, err := readVectorFile(path)
	if err != nil {
		t.Fatalf("read copy: %v", err)
	}
	change(vf)
	raw, err := json.Marshal(vf)
	if err != nil {
		t.Fatalf("marshal copy: %v", err)
	}
	if err := writeFile(path, raw); err != nil {
		t.Fatalf("write copy: %v", err)
	}
}

// replaceInFile replaces the first occurrence of old in a copied file.
func replaceInFile(t *testing.T, path, old, repl string) {
	t.Helper()
	raw, err := readFile(path)
	if err != nil {
		t.Fatalf("read copy: %v", err)
	}
	if !bytes.Contains(raw, []byte(old)) {
		t.Fatalf("%q not found in copy", old)
	}
	out := bytes.Replace(raw, []byte(old), []byte(repl), 1)
	if err := writeFile(path, out); err != nil {
		t.Fatalf("write copy: %v", err)
	}
}

// runCopy runs all suites on a directory and returns the output and the differences.
func runCopy(t *testing.T, dir string) (string, int, error) {
	t.Helper()
	var buf bytes.Buffer
	n, err := run(&buf, dir)
	return buf.String(), n, err
}

// TestRunRepositoryFilesHasNoDifference runs all three suites on the repository.
func TestRunRepositoryFilesHasNoDifference(t *testing.T) {
	out, n, err := runCopy(t, "..")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 0 || !strings.HasSuffix(out, "differences: 0\n") {
		t.Fatalf("differences %d, want 0\n%s", n, out)
	}
}

// TestResultFile compares the output with doc/recheck/result.txt.
func TestResultFile(t *testing.T) {
	var buf bytes.Buffer
	if _, err := run(&buf, ".."); err != nil {
		t.Fatalf("run: %v", err)
	}
	out := buf.String()
	want, err := os.ReadFile("result.txt")
	if err != nil {
		t.Fatalf("result.txt is missing: %v", err)
	}
	if string(want) != out {
		t.Fatalf("result.txt differs from the run output")
	}
}

func TestOneChangedOutputByteIsOneDifference(t *testing.T) {
	dir := copyDocs(t)
	editVectors(t, dir, "peer.json", func(vf *vectorFile) {
		out := []byte(vf.Vectors[0].Output)
		if out[0] == '0' {
			out[0] = '1'
		} else {
			out[0] = '0'
		}
		vf.Vectors[0].Output = string(out)
	})
	text, n, err := runCopy(t, dir)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 1 {
		t.Fatalf("differences %d, want 1\n%s", n, text)
	}
	if !strings.Contains(text, "peer.json transport-public-key DIFFERENT") {
		t.Fatalf("no DIFFERENT line for the changed vector\n%s", text)
	}
}

func TestRemovedVectorIsADifference(t *testing.T) {
	dir := copyDocs(t)
	editVectors(t, dir, "network.json", func(vf *vectorFile) {
		vf.Vectors = vf.Vectors[1:]
	})
	text, n, err := runCopy(t, dir)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 1 || !strings.Contains(text, "network.json join-code MISSING") {
		t.Fatalf("removed vector: differences %d\n%s", n, text)
	}
}

func TestDuplicatedVectorIsADifference(t *testing.T) {
	dir := copyDocs(t)
	editVectors(t, dir, "peer.json", func(vf *vectorFile) {
		vf.Vectors = append(vf.Vectors, vf.Vectors[0])
	})
	text, n, err := runCopy(t, dir)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 1 || !strings.Contains(text, "peer.json transport-public-key DUPLICATE count 2") {
		t.Fatalf("duplicated vector: differences %d\n%s", n, text)
	}
}

func TestRenamedVectorIsADifference(t *testing.T) {
	dir := copyDocs(t)
	editVectors(t, dir, "peer.json", func(vf *vectorFile) {
		vf.Vectors[0].Name = "transport-key"
	})
	text, n, err := runCopy(t, dir)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	// The old name is missing and the new name is unknown: two differences.
	if n != 2 || !strings.Contains(text, "peer.json transport-key UNKNOWN") {
		t.Fatalf("renamed vector: differences %d\n%s", n, text)
	}
}

func TestVersionMismatchFails(t *testing.T) {
	dir := copyDocs(t)
	editVectors(t, dir, "peer.json", func(vf *vectorFile) { vf.Version = 1 })
	if _, _, err := runCopy(t, dir); err == nil {
		t.Fatal("version mismatch did not fail")
	}
}

func TestVersionFourFails(t *testing.T) {
	dir := copyDocs(t)
	replaceInFile(t, filepath.Join(dir, "PEER_SPEC.md"), "| Specification version | 2 |", "| Specification version | 4 |")
	editVectors(t, dir, "peer.json", func(vf *vectorFile) { vf.Version = 4 })
	if _, _, err := runCopy(t, dir); err == nil {
		t.Fatal("version 4 did not fail")
	}
}

func TestMissingSpecVersionFails(t *testing.T) {
	dir := copyDocs(t)
	replaceInFile(t, filepath.Join(dir, "PEER_SPEC.md"), "| Specification version | 2 |", "| Version | 1 |")
	if _, _, err := runCopy(t, dir); err == nil {
		t.Fatal("missing specification version did not fail")
	}
}

func TestMissingVectorFileFails(t *testing.T) {
	dir := copyDocs(t)
	if err := os.Remove(filepath.Join(dir, "vectors", "peer.json")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, _, err := runCopy(t, dir); err == nil {
		t.Fatal("missing vector file did not fail")
	}
}

func TestSpecVersionOfTruncatedHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "short.md")
	if err := writeFile(path, []byte("| Specification version | 1")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := specVersion(path); err == nil {
		t.Fatal("truncated header row was accepted")
	}
}

func TestCheckVersion(t *testing.T) {
	cases := []struct {
		spec, json, most int
		ok               bool
	}{
		{1, 1, 4, true},
		{2, 2, 4, true},
		{1, 2, 4, false},
		{3, 3, 4, true},
		{4, 4, 4, true},
		{5, 5, 4, false},
		{4, 4, 3, false},
		{0, 0, 4, false},
	}
	for _, c := range cases {
		err := checkVersion(c.spec, c.json, c.most)
		if (err == nil) != c.ok {
			t.Errorf("checkVersion(%d, %d, %d) = %v, want ok %v", c.spec, c.json, c.most, err, c.ok)
		}
	}
}

// TestNoGoFileImportsVectors enforces the independence rule: no file of this
// module imports a path that contains doc/vectors.
func TestNoGoFileImportsVectors(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no Go files found")
	}
	fset := token.NewFileSet()
	for _, f := range files {
		parsed, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("import path of %s: %v", f, err)
			}
			if strings.Contains(path, "doc/vectors") {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}

// TestNoNetworkOrSleep keeps the unit tests and the program off the network and
// off fixed waits: no file imports a network package, and none calls the sleep function of package time.
func TestNoNetworkOrSleep(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	fset := token.NewFileSet()
	for _, f := range files {
		parsed, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, imp := range parsed.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path == "net" || strings.HasPrefix(path, "net/") {
				t.Errorf("%s imports %s", f, path)
			}
		}
		raw, err := readFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if strings.Contains(string(raw), "time."+"Sleep") {
			t.Errorf("%s calls the sleep function of package time", f)
		}
	}
}

func TestMissingGroupsFileFails(t *testing.T) {
	dir := copyDocs(t)
	if err := os.Remove(filepath.Join(dir, "vectors", "groups.json")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, _, err := runCopy(t, dir); err == nil || !strings.Contains(err.Error(), "groups.json") {
		t.Fatalf("run without groups: err = %v", err)
	}
}

func TestOneChangedRefusalIsOneDifference(t *testing.T) {
	dir := copyDocs(t)
	editVectors(t, dir, "groups.json", func(vf *vectorFile) { vf.Invalid[0].Rule = "BAD_SIGNATURE" })
	text, n, err := runCopy(t, dir)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 1 || !strings.Contains(text, "link-unknown-format DIFFERENT expected BAD_SIGNATURE calculated UNKNOWN_FORMAT") {
		t.Fatalf("changed refusal: differences %d\n%s", n, text)
	}
}

func TestGoModHasNoRequire(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if strings.Contains(string(raw), "require") {
		t.Fatal("go.mod has a require line")
	}
	if !strings.Contains(string(raw), "module github.com/thanosa75/krypton/doc/recheck") {
		t.Fatal("go.mod has another module path")
	}
}
