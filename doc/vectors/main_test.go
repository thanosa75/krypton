package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// generated lists the committed documents with their generators.
var generated = []struct {
	path string
	gen  func() ([]byte, error)
}{
	{outputPath, generate},
	{networkPath, generateNetwork},
}

// TestCommittedFileMatchesGenerator checks that each committed document is what
// its generator makes. A failure means the file must be regenerated.
func TestCommittedFileMatchesGenerator(t *testing.T) {
	for _, g := range generated {
		want, err := g.gen()
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(g.path)
		if err != nil {
			t.Fatalf("read %s: %v", g.path, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is not what the generator makes; run: cd doc/vectors && go run .", g.path)
		}
	}
}

// TestRunWritesFile checks that run writes the generated document to the path.
func TestRunWritesFile(t *testing.T) {
	for _, g := range generated {
		path := filepath.Join(t.TempDir(), g.path)
		if err := run(path, g.gen); err != nil {
			t.Fatal(err)
		}
		got, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
		if err != nil {
			t.Fatal(err)
		}
		want, err := g.gen()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s written by run differs from its generator", g.path)
		}
	}
}

// TestRunMissingDirectory checks that run reports an error when the directory
// of the output does not exist.
func TestRunMissingDirectory(t *testing.T) {
	for _, g := range generated {
		path := filepath.Join(t.TempDir(), "missing", g.path)
		if err := run(path, g.gen); err == nil {
			t.Errorf("run of %s into a missing directory succeeded", g.path)
		}
	}
}
