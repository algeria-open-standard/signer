package aos

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// What the format .hr adds to the core (format .hr 0.1, section 4): which
// parts a segment must hold, and that every segment of a file is about one
// person.

// HR is the format this package writes.
var HR = Format{ID: "hr", Version: "0.1", Profile: "employee-file"}

// The types of the parts of a .hr file.
const (
	PartIdentity   = "hr.identity"
	PartEmployment = "hr.employment"
	PartPayroll    = "hr.payroll"
	PartLeave      = "hr.leave"
	PartDocuments  = "hr.documents"
)

// Birth is the birth of a person.
type Birth struct {
	Date     string `json:"date"`
	Presumed bool   `json:"presumed,omitempty"`
	Place    string `json:"place,omitempty"`
	Country  string `json:"country,omitempty"`
}

// Contact is how to reach a person. Optional, and left out when nothing asks for it.
type Contact struct {
	Email   string `json:"email,omitempty"`
	Phone   string `json:"phone,omitempty"`
	Address string `json:"address,omitempty"`
}

// Person is who a file is about.
type Person struct {
	FamilyName   string       `json:"familyName"`
	GivenNames   string       `json:"givenNames"`
	FamilyNameAr string       `json:"familyNameAr,omitempty"`
	GivenNamesAr string       `json:"givenNamesAr,omitempty"`
	Gender       string       `json:"gender,omitempty"`
	Birth        Birth        `json:"birth"`
	Nationality  string       `json:"nationality,omitempty"`
	Identifiers  []Identifier `json:"identifiers,omitempty"`
	Contact      *Contact     `json:"contact,omitempty"`
}

// Identity is the part hr.identity.
type Identity struct {
	Type    string `json:"type"`
	Version string `json:"version"`
	Person  Person `json:"person"`
}

// ReadIdentity reads a part hr.identity, by the exact names of its members.
// ok is false when the part is not JSON.
func ReadIdentity(raw []byte) (id Identity, ok bool) {
	top := members(raw)
	if top == nil {
		// the reference reads any JSON value and finds no person in one that is not an object
		var value any
		return id, json.Unmarshal(raw, &value) == nil
	}
	id.Type, _ = textOf(top, "type")
	id.Version, _ = textOf(top, "version")
	person := members(top["person"])
	p := &id.Person
	p.FamilyName, _ = textOf(person, "familyName")
	p.GivenNames, _ = textOf(person, "givenNames")
	p.FamilyNameAr, _ = textOf(person, "familyNameAr")
	p.GivenNamesAr, _ = textOf(person, "givenNamesAr")
	p.Gender, _ = textOf(person, "gender")
	p.Nationality, _ = textOf(person, "nationality")
	birth := members(person["birth"])
	p.Birth.Date, _ = textOf(birth, "date")
	p.Birth.Place, _ = textOf(birth, "place")
	p.Birth.Country, _ = textOf(birth, "country")
	p.Birth.Presumed = string(bytes.TrimSpace(birth["presumed"])) == "true"
	if items, isList := listOf(person, "identifiers"); isList {
		p.Identifiers = identifiersOf(items)
	}
	return id, true
}

// squash reduces a name to what is compared: its letters and digits, of any
// script, without accents or marks and without case. A name in Arabic stays a
// name: two people who bear different ones are two people.
func squash(s string) string {
	var b strings.Builder
	for _, r := range norm.NFKD.String(s) {
		if unicode.IsMark(r) {
			continue
		}
		r = unicode.ToLower(r)
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type subject struct {
	nin, civil string
	sequence   int
}

func subjectOf(id Identity) subject {
	s := subject{civil: squash(id.Person.FamilyName) + "|" + squash(id.Person.GivenNames) + "|" + id.Person.Birth.Date}
	for _, i := range id.Person.Identifiers {
		if i.Scheme == "dz:nin" && i.Value != "" {
			s.nin = squash(i.Value)
			break
		}
	}
	return s
}

// CheckHR makes the checks of the format, on top of the verification of the
// core. It returns findings in the same shape.
func CheckHR(data []byte) []Finding {
	findings := []Finding{}
	file, err := Open(data)
	if err != nil {
		return findings
	}
	var first *subject
	for _, s := range file.Segments {
		_, header, problems := ReadHeader(s)
		if header == nil || len(problems) > 0 {
			continue
		}
		var identity *PartEntry
		for _, required := range []string{PartIdentity, PartEmployment} {
			found := false
			for i := range header.Parts {
				if header.Parts[i].Type == required {
					found = true
					if required == PartIdentity && identity == nil {
						identity = &header.Parts[i]
					}
				}
			}
			if !found {
				findings = append(findings, Finding{Level: "error", Code: "hr-part-missing", Message: "a segment of a .hr file must hold a part of type " + required, Segment: s.Sequence, Path: required})
			}
		}
		if identity == nil {
			continue
		}
		raw := s.File(identity.Path)
		if raw == nil {
			findings = append(findings, Finding{Level: "warning", Code: "hr-identity-withheld", Message: "the identity of the person was withheld from this segment: it cannot be told whose it is", Segment: s.Sequence})
			continue
		}
		id, ok := ReadIdentity(raw)
		if !ok {
			findings = append(findings, Finding{Level: "error", Code: "hr-identity", Message: "the identity part is not JSON", Segment: s.Sequence})
			continue
		}
		who := subjectOf(id)
		who.sequence = s.Sequence
		if first == nil {
			first = &who
			continue
		}
		// one person: the same national number when both segments give one, the same name and date of birth otherwise
		same := first.civil == who.civil
		if first.nin != "" && who.nin != "" {
			same = first.nin == who.nin
		}
		if !same {
			findings = append(findings, Finding{Level: "error", Code: "hr-subject", Message: fmt.Sprintf("segment %d is about another person than segment %d", s.Sequence, first.sequence), Segment: s.Sequence})
		}
	}
	return findings
}

// VerifyHR verifies a .hr file: the core, then the rules of the format.
func VerifyHR(data []byte, trust []TrustKey) *Report {
	r := Verify(data, trust)
	if r.Format != HR.ID || len(r.Segments) == 0 {
		return r
	}
	for _, f := range CheckHR(data) {
		r.Findings = append(r.Findings, f)
		if f.Level == "error" {
			r.Valid = false
		}
	}
	return r
}
