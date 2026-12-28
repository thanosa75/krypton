package replica_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestStandardLibraryOnly(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	const want = "github.com/thanosa75/krypton/sync/replica"
	got := strings.Fields(string(out))
	if len(got) != 1 || got[0] != want {
		t.Errorf("non-standard dependencies = %v, want only %s", got, want)
	}
}
