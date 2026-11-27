package aos

import (
	"bytes"
	"encoding/json"
	"regexp"
)

// JSON as the standard reads it (AOS Core, section 3.1): member names are
// exact, and an object never holds the same name twice. The second rule
// matters for security: with a repeated member, one reader would show the
// first value and another the last, both under the same valid seal.

// repeatedMember finds a name repeated inside one object of a JSON text. The
// text must already be valid JSON.
func repeatedMember(text []byte) (name string, found bool) {
	var stack []map[string]bool // the names of each object being read, nil for an array
	expectName := false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '"':
			j := i + 1
			for j < len(text) && text[j] != '"' {
				if text[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(text) {
				return "", false
			}
			if expectName && len(stack) > 0 {
				var member string
				_ = json.Unmarshal(text[i:j+1], &member)
				names := stack[len(stack)-1]
				if names[member] {
					return member, true
				}
				names[member] = true
				expectName = false
			}
			i = j
		case '{':
			stack = append(stack, map[string]bool{})
			expectName = true
		case '[':
			stack = append(stack, nil)
			expectName = false
		case '}', ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			expectName = false
		case ',':
			expectName = len(stack) > 0 && stack[len(stack)-1] != nil
		}
	}
	return "", false
}

// jsonProblem says why a text is not JSON as the standard reads it; "" when it is.
func jsonProblem(text []byte) string {
	if !json.Valid(text) {
		return "not JSON"
	}
	if name, twice := repeatedMember(text); twice {
		quoted, _ := json.Marshal(name)
		return "the member " + string(quoted) + " appears twice in one object"
	}
	return ""
}

// members reads a JSON object into its members, by their exact names. The
// standard library matches the names of a struct without regard to case; the
// standard does not, and two readers must not disagree on a header. nil when
// the value is not an object.
func members(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// textOf reads a member that is a JSON string; ok is false for anything else.
func textOf(m map[string]json.RawMessage, name string) (value string, ok bool) {
	raw := bytes.TrimSpace(m[name])
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	return value, json.Unmarshal(raw, &value) == nil
}

// listOf reads a member that is a JSON array; ok is false for anything else.
func listOf(m map[string]json.RawMessage, name string) (items []json.RawMessage, ok bool) {
	raw := bytes.TrimSpace(m[name])
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	return items, json.Unmarshal(raw, &items) == nil
}

// utcForm is a date and time as the standard writes it: RFC 3339, in UTC,
// ending with Z. An offset, a date alone or a looser spelling is refused.
var utcForm = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d+)?Z$`)
