package peer_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestImportFromOutside builds a program in a separate module that imports
// the packages of this module by their module path.
func TestImportFromOutside(t *testing.T) {
	list := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Path}}\n{{.GoVersion}}\n{{.Dir}}")
	out, err := list.Output()
	if err != nil {
		t.Fatalf("go list -m: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 3 {
		t.Fatalf("go list -m printed %d lines, want 3: %q", len(lines), out)
	}
	modPath, goVersion, dir := lines[0], lines[1], lines[2]
	if modPath != "github.com/thanosa75/krypton/sync" {
		t.Fatalf("module path = %q, want github.com/thanosa75/krypton/sync", modPath)
	}

	outside := t.TempDir()
	gomod := "module example.com/outside\n\n" +
		"go " + goVersion + "\n\n" +
		"require github.com/thanosa75/krypton/sync v0.0.0\n\n" +
		"replace github.com/thanosa75/krypton/sync => " + strconv.Quote(dir) + "\n"
	mainGo := `package main

import (
	"github.com/thanosa75/krypton/sync/peer"
	_ "github.com/thanosa75/krypton/sync/replica"
)

func main() {
	var err error = &peer.Error{Code: "example"}
	_ = err.Error()
}
`
	if err := os.WriteFile(filepath.Join(outside, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "main.go"), []byte(mainGo), 0o600); err != nil {
		t.Fatal(err)
	}

	build := exec.CommandContext(t.Context(), "go", "build", ".")
	build.Dir = outside
	build.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=mod")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build of the outside program: %v\n%s", err, out)
	}
}
