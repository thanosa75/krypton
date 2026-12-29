package main

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// refusalRow matches a row of the refusal table of the spec: the name in the first column.
var refusalRow = regexp.MustCompile("^\\| `([A-Z_]+)` \\|")

// specRefusalNames returns the names of the refusal table of PEER_GROUPS_SPEC.md, in order.
func specRefusalNames(t *testing.T) []string {
	t.Helper()
	text := groupsSpecText(t)
	start := strings.Index(text, "### Refusal rules")
	end := strings.Index(text, "There are 41 names")
	if start < 0 || end < start {
		t.Fatal("the refusal table is not where the test expects it")
	}
	var names []string
	for _, line := range strings.Split(text[start:end], "\n") {
		if m := refusalRow.FindStringSubmatch(line); m != nil {
			names = append(names, m[1])
		}
	}
	return names
}

// TestRefusalTableMatchesSpec checks that the constants are the 41 names of the
// table of PEER_GROUPS_SPEC.md, in the same order.
func TestRefusalTableMatchesSpec(t *testing.T) {
	want := specRefusalNames(t)
	if len(want) != 41 {
		t.Fatalf("the spec table has %d names, want 41", len(want))
	}
	got := make([]string, 0, len(refusals))
	for _, r := range refusals {
		got = append(got, string(r))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("refusal constants differ from the spec table:\n got %v\nwant %v", got, want)
	}
}

// TestEveryRefusalHasInvalidExample checks that each of the 41 names has an
// example in the invalid list, and that no example names an unknown rule.
func TestEveryRefusalHasInvalidExample(t *testing.T) {
	examples, err := invalidExamples(mustScenario(t))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range examples {
		seen[e.Refusal] = true
	}
	var missing []string
	for _, r := range refusals {
		if !seen[string(r)] {
			missing = append(missing, string(r))
		}
	}
	if len(missing) > 0 {
		t.Errorf("%d refusal names have no invalid example: %v", len(missing), missing)
	}
	known := map[string]bool{}
	for _, r := range refusals {
		known[string(r)] = true
	}
	for _, e := range examples {
		if !known[e.Refusal] {
			t.Errorf("example %s names %s, which is not in the table", e.Name, e.Refusal)
		}
	}
}

// TestInvalidExamplesFromFile checks that the invalid list of groups.json is
// what the generator makes, so that each example is refused as it says.
func TestInvalidExamplesFromFile(t *testing.T) {
	data, err := os.ReadFile(groupsOutputPath)
	if err != nil {
		t.Fatalf("read %s: %v", groupsOutputPath, err)
	}
	var doc groupsDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse %s: %v", groupsOutputPath, err)
	}
	want, err := invalidExamples(mustScenario(t))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doc.Invalid, want) {
		t.Fatal("the invalid list of groups.json is not what the generator makes; run: cd doc/vectors && go run .")
	}
}

// TestGenerateGroupsIsDeterministic checks that two runs give the same bytes.
func TestGenerateGroupsIsDeterministic(t *testing.T) {
	a, err := generateGroups()
	if err != nil {
		t.Fatal(err)
	}
	b, err := generateGroups()
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("generateGroups gives different bytes on two runs")
	}
	if !strings.HasSuffix(string(a), "\n") || strings.HasSuffix(string(a), "\n\n") {
		t.Error("groups.json must end with exactly one newline")
	}
}
