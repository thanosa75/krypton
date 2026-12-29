package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestCommittedFileMatchesGenerator checks that peer.json is what the generator
// makes. A failure means the file must be regenerated.
func TestCommittedFileMatchesGenerator(t *testing.T) {
	want, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read %s: %v", outputPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("peer.json is not what the generator makes; run: cd doc/vectors && go run .")
	}
}

// TestRunWritesFile checks that run writes the generated document to the path.
func TestRunWritesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), outputPath)
	if err := run(path); err != nil {
		t.Fatal(err)
	}
	got, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	want, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("the file written by run differs from generate")
	}
}

// TestRunMissingDirectory checks that run reports an error when the directory
// of the output does not exist.
func TestRunMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", outputPath)
	if err := run(path); err == nil {
		t.Fatal("run into a missing directory succeeded")
	}
}
