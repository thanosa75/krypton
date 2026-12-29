// groups_invalid.go builds the invalid examples of groups.json and the file itself.
// Each example is an input that the checks of groups_check.go must refuse with
// the named rule. The file holds one example for each of the 41 refusal names.
//
// Inputs: the scenario of groups.go (for the objects) and the valid vectors.
// Outputs: groups.json, indented by two spaces, with a final newline. Calls:
// groupVectors, newScenario and the checks of groups_check.go.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// invalidExample is one refused input in groups.json. The check that refuses it
// is named by refusal, and the input is written as hex.
type invalidExample struct {
	Name    string `json:"name"`
	Refusal string `json:"refusal"`
	Hex     string `json:"hex"`
}

// invalidCase is an example together with the check that must refuse it.
type invalidCase struct {
	name  string
	rule  refusal
	input []byte
	check func(in []byte) error
}

// groupsDocument is the top level of groups.json.
type groupsDocument struct {
	Spec    string           `json:"spec"`
	Version int              `json:"version"`
	Vectors []groupVector    `json:"vectors"`
	Invalid []invalidExample `json:"invalid"`
}

// frameCase returns a case in which the frame check refuses the input.
func frameCase(name string, rule refusal, input []byte, allowed map[frameType]bool) invalidCase {
	return invalidCase{
		name:  name,
		rule:  rule,
		input: input,
		check: func(in []byte) error {
			_, _, err := checkGroupFrame(in, allowed)
			return err
		},
	}
}

// invalidCases returns the invalid examples, in the order of groups.json. The
// scenario is passed for the object cases; the frame and decoder cases need none.
func invalidCases(s *scenario) []invalidCase {
	_ = s
	listDone := []byte{protocolVersion, byte(frameListDone), 0, 0, 0, 0}
	none := map[frameType]bool{}
	everyFrame := map[frameType]bool{frameListDone: true}
	return []invalidCase{
		{
			name:  "frame-unknown-version",
			rule:  refusalUnknownFormat,
			input: []byte{2, byte(frameListDone), 0, 0, 0, 0},
			check: func(in []byte) error {
				_, _, err := checkGroupFrame(in, everyFrame)
				return err
			},
		},
		{
			name:  "frame-unknown-type",
			rule:  refusalMalformedMessage,
			input: []byte{protocolVersion, 0x7f, 0, 0, 0, 0},
			check: func(in []byte) error {
				_, _, err := checkGroupFrame(in, everyFrame)
				return err
			},
		},
		{
			name:  "frame-short-header",
			rule:  refusalMalformedMessage,
			input: []byte{protocolVersion, byte(frameListDone)},
			check: func(in []byte) error {
				_, _, err := checkGroupFrame(in, everyFrame)
				return err
			},
		},
		frameCase("frame-over-limit", refusalMessageTooLong,
			append(append([]byte{}, listDone...), 0), everyFrame),
		frameCase("frame-not-allowed", refusalMessageOutOfOrder, listDone, none),
		frameCase("frame-wrong-length", refusalMalformedMessage,
			[]byte{protocolVersion, byte(frameJoinProof), 0, 0, 0, 0}, map[frameType]bool{frameJoinProof: true}),
		frameCase("frame-header-length", refusalMalformedMessage,
			[]byte{protocolVersion, byte(frameListDone), 0, 0, 0, 5}, everyFrame),
		{
			name:  "text-over-limit",
			rule:  refusalLimitExceeded,
			input: []byte{0, 3, 'a', 'b', 'c'},
			check: func(in []byte) error {
				_, err := newDecoder(in).text(2)
				return err
			},
		},
		{
			name:  "text-not-utf8",
			rule:  refusalMalformedObject,
			input: []byte{0, 1, 0xff},
			check: func(in []byte) error {
				_, err := newDecoder(in).text(10)
				return err
			},
		},
		{
			name:  "field-shorter-than-length",
			rule:  refusalMalformedObject,
			input: []byte{1, 2},
			check: func(in []byte) error {
				_, err := newDecoder(in).take(4)
				return err
			},
		},
		{
			name:  "trailing-bytes",
			rule:  refusalMalformedObject,
			input: []byte{1, 2},
			check: func(in []byte) error {
				d := newDecoder(in)
				if _, err := d.u8(); err != nil {
					return err
				}
				return d.end()
			},
		},
		{
			name:  "count-over-limit",
			rule:  refusalLimitExceeded,
			input: []byte{0, 2},
			check: func(in []byte) error {
				_, err := newDecoder(in).count(1)
				return err
			},
		},
		{
			name:  "signed-shorter-than-signature",
			rule:  refusalMalformedObject,
			input: make([]byte, 10),
			check: func(in []byte) error {
				_, _, err := splitSigned(in)
				return err
			},
		},
	}
}

// invalidExamples builds the examples of groups.json and checks that each one is
// refused by the rule it names. It fails when a check does not refuse its input.
func invalidExamples(s *scenario) ([]invalidExample, error) {
	cases := invalidCases(s)
	out := make([]invalidExample, 0, len(cases))
	for _, c := range cases {
		err := c.check(c.input)
		got, ok := refusalOf(err)
		if !ok || got != c.rule {
			return nil, fmt.Errorf("invalid example %s: got %w, want %s", c.name, err, c.rule)
		}
		out = append(out, invalidExample{Name: c.name, Refusal: string(c.rule), Hex: hex.EncodeToString(c.input)})
	}
	return out, nil
}

// generateGroups returns groups.json: indented by two spaces, with a final newline.
func generateGroups() ([]byte, error) {
	vs, err := groupVectors()
	if err != nil {
		return nil, err
	}
	s, err := newScenario()
	if err != nil {
		return nil, err
	}
	invalid, err := invalidExamples(s)
	if err != nil {
		return nil, err
	}
	doc := groupsDocument{Spec: groupsSpecPath, Version: groupsSpecVersion, Vectors: vs, Invalid: invalid}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode groups.json: %w", err)
	}
	return append(data, '\n'), nil
}
