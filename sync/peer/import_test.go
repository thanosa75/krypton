package peer_test

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestImportFromOutside builds a program in a separate module that imports
// the packages of this module by their module path. The outside module gets the
// require blocks and the go.sum of this module, so the build needs no download.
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

	src, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	ownMod, err := src.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	ownSum, err := src.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	// The require blocks come after the module and go lines of this module.
	start := strings.Index(string(ownMod), "require")
	if start < 0 {
		t.Fatal("go.mod of this module has no require block")
	}

	outside := t.TempDir()
	gomod := "module example.com/outside\n\n" +
		"go " + goVersion + "\n\n" +
		"require github.com/thanosa75/krypton/sync v0.0.0\n\n" +
		string(ownMod[start:]) + "\n" +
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
	out2, err := os.OpenRoot(outside)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out2.Close() }()
	if err := out2.WriteFile("go.mod", []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := out2.WriteFile("go.sum", ownSum, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := out2.WriteFile("main.go", []byte(mainGo), 0o600); err != nil {
		t.Fatal(err)
	}

	build := exec.CommandContext(t.Context(), "go", "build", ".")
	build.Dir = outside
	build.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOFLAGS=-mod=mod")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build of the outside program: %v\n%s", err, out)
	}
}

// TestNoKeyStoreOfAnOperatingSystem checks that the dependencies of peer, built
// for each operating system, include no key store of that system.
// peer holds no key store of an operating system, because the caller supplies the Store.
func TestNoKeyStoreOfAnOperatingSystem(t *testing.T) {
	forbidden := []string{
		"github.com/zalando/go-keyring",
		"github.com/99designs/keyring",
		"github.com/keybase/go-keychain",
		"github.com/danieljoos/wincred",
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", ".")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list -deps: %v", err)
			}
			for _, pkg := range strings.Fields(string(out)) {
				for _, f := range forbidden {
					if pkg == f || strings.HasPrefix(pkg, f+"/") {
						t.Errorf("%s: dependency %s, a key store of an operating system", goos, pkg)
					}
				}
			}
		})
	}
}
