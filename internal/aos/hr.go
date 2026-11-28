package aos

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// What the format .hr adds to the core (format .hr 0.2, section 4): which
// parts a segment must hold, that every segment of a file is about one
// person, and that each part is read by the version it declares.

// HR is the format .hr as this package knows it. AOS Signer writes no part:
// it reads them, of either version.
var HR = Format{ID: "hr", Version: "0.2", Profile: "employee-file"}

// HRVersions are the versions of the parts of .hr this package reads, each by
// its own shape (format .hr, section 9): 0.1, and 0.2 built on the common
// blocks of the standard.
var HRVersions = []string{"0.1", "0.2"}

func knownHRVersion(v string) bool {
	for _, k := range HRVersions {
		if v == k {
			return true
		}
	}
	return false
}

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

// ReadIdentity reads a part hr.identity, by the exact names of its members and
// by the version the part declares. In 0.1 the gender, the birth and the
// contact are inside person and the date of birth is person.birth.date; in 0.2
// (the common person) the date of birth is person.birthDate and the gender,
// the birth and the contact are beside person. Either way the result has the
// same shape. A part of a version not known here is read for what is
// recognised. ok is false when the part is not JSON.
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
	p.Nationality, _ = textOf(person, "nationality")
	// where the gender and the birth are, by version
	around := person
	if id.Version == "0.2" {
		around = top
	}
	p.Gender, _ = textOf(around, "gender")
	birth := members(around["birth"])
	if !knownHRVersion(id.Version) {
		// read for what is recognised: wherever it stands
		if p.Gender == "" {
			p.Gender, _ = textOf(top, "gender")
		}
		if birth == nil {
			birth = members(top["birth"])
		}
	}
	p.Birth.Place, _ = textOf(birth, "place")
	p.Birth.Country, _ = textOf(birth, "country")
	p.Birth.Presumed = string(bytes.TrimSpace(birth["presumed"])) == "true"
	p.Birth.Date = birthDateOf(id.Version, person)
	if items, isList := listOf(person, "identifiers"); isList {
		p.Identifiers = identifiersOf(items)
	}
	return id, true
}

// birthDateOf is the date of birth of a person, read by the version of the
// part: person.birth.date in 0.1, person.birthDate in 0.2, and for a version
// not known here the one of 0.2 when it is there, the one of 0.1 otherwise.
func birthDateOf(version string, person map[string]json.RawMessage) string {
	in01, _ := textOf(members(person["birth"]), "date")
	in02, has02 := textOf(person, "birthDate")
	switch version {
	case "0.1":
		return in01
	case "0.2":
		return in02
	}
	if has02 {
		return in02
	}
	return in01
}

// partVersion is the version a JSON part declares, and whether it is JSON at
// all. A part that is JSON but declares no version as text has the version "".
func partVersion(raw []byte) (version string, isJSON bool) {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	version, _ = textOf(members(raw), "version")
	return version, true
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
		// the version of each part that is there: one not known here is read for what it recognises, and said
		for _, p := range header.Parts {
			if !strings.HasPrefix(p.Type, "hr.") {
				continue
			}
			raw := s.File(p.Path)
			if raw == nil {
				continue
			}
			version, isJSON := partVersion(raw)
			if !isJSON {
				continue
			}
			// codes of the vocabularies that may grow: an unknown one is said, never refused. The pay elements are
			// one vocabulary for both versions; the kinds of documents are a closed list in 0.1 and a vocabulary from 0.2
			findings = append(findings, unknownCodesOf(p, raw, version, s.Sequence)...)
			if knownHRVersion(version) {
				continue
			}
			shown := "undefined"
			if v := members(raw); v != nil {
				if rawVersion, present := v["version"]; present {
					shown = string(bytes.TrimSpace(rawVersion))
				}
			}
			findings = append(findings, Finding{Level: "warning", Code: "hr-version-unknown", Message: fmt.Sprintf("%s declares version %s of the part, which this reader does not know: it is kept as it is and read only for what is recognised", p.Path, shown), Segment: s.Sequence, Path: p.Path})
		}
		findings = append(findings, payslipRules(header.Parts, s.File, s.Sequence)...)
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

// payslipRules applies rules 6 and 7 of the format to the payroll parts 0.2 of
// one segment, written by year or by month: every payslip is of the year its
// part states, and of its month when the part states one, and that month is of
// that year (hr-payroll-month); a month has at most one payslip in a segment,
// whether the two are in one part or in two (hr-payslip-duplicate). Only the
// parts that are there are read: of a withheld part nothing is known.
func payslipRules(parts []PartEntry, read func(string) []byte, sequence int) []Finding {
	out := []Finding{}
	seen := map[string]string{}
	for _, p := range parts {
		if p.Type != PartPayroll {
			continue
		}
		raw := read(p.Path)
		if raw == nil {
			continue
		}
		part := members(raw)
		if part == nil {
			continue
		}
		if version, _ := textOf(part, "version"); version == "0.1" {
			continue
		}
		// the year and the month the part states; a month that is stated and is not a text matches no payslip
		year := strings.TrimSpace(string(part["year"]))
		_, statesMonth := part["month"]
		partMonth, _ := textOf(part, "month")
		ofYear := func(month string) bool {
			return len(month) >= 4 && year != "" && strings.TrimLeft(month[:4], "0") == strings.TrimLeft(year, "0")
		}
		var slips []json.RawMessage
		_ = json.Unmarshal(part["payslips"], &slips)
		for _, rawSlip := range slips {
			slip := members(rawSlip)
			month, ok := textOf(slip, "month")
			if !ok {
				// the parts 0.1 named it "period"; a part of an unknown version is read for what is recognised
				if month, ok = textOf(slip, "period"); !ok {
					continue
				}
			}
			switch {
			case statesMonth && month != partMonth:
				out = append(out, Finding{Level: "error", Code: "hr-payroll-month", Message: fmt.Sprintf("%s says it holds the month %s and holds a payslip of %s", p.Path, partMonth, month), Segment: sequence, Path: p.Path})
			case !statesMonth && !ofYear(month), statesMonth && month == partMonth && !ofYear(month):
				out = append(out, Finding{Level: "error", Code: "hr-payroll-month", Message: fmt.Sprintf("%s says it holds the year %s and holds a payslip of %s", p.Path, year, month), Segment: sequence, Path: p.Path})
			}
			if first, twice := seen[month]; twice {
				where := first + " and " + p.Path
				if first == p.Path {
					where = "both in " + p.Path
				}
				out = append(out, Finding{Level: "error", Code: "hr-payslip-duplicate", Message: fmt.Sprintf("the month %s has two payslips in this segment (%s): a month has one", month, where), Segment: sequence, Path: p.Path})
			} else {
				seen[month] = p.Path
			}
		}
		if statesMonth && !ofYear(partMonth) {
			out = append(out, Finding{Level: "error", Code: "hr-payroll-month", Message: fmt.Sprintf("%s says it holds the month %s of the year %s", p.Path, partMonth, year), Segment: sequence, Path: p.Path})
		}
	}
	return out
}

// unknownCodesOf looks at the codes of one part of a .hr file: the code of
// each line of each payslip, and from 0.2 the kind of each attached document.
func unknownCodesOf(p PartEntry, raw []byte, version string, sequence int) []Finding {
	out := []Finding{}
	switch p.Type {
	case PartPayroll:
		var part struct {
			Payslips []struct {
				Month  string `json:"month"`
				Period string `json:"period"`
				Lines  []struct {
					Code string `json:"code"`
				} `json:"lines"`
			} `json:"payslips"`
		}
		if json.Unmarshal(raw, &part) != nil {
			return out
		}
		for _, slip := range part.Payslips {
			month := slip.Month
			if month == "" {
				month = slip.Period
			}
			for _, line := range slip.Lines {
				out = append(out, unknownCode(line.Code, vocabPayElements, fmt.Sprintf("%s, a line of the payslip of %s", p.Path, month), sequence, p.Path)...)
			}
		}
	case PartDocuments:
		if version == "0.1" {
			return out
		}
		var part struct {
			Documents []struct {
				Kind string `json:"kind"`
				Path string `json:"path"`
			} `json:"documents"`
		}
		if json.Unmarshal(raw, &part) != nil {
			return out
		}
		for _, d := range part.Documents {
			out = append(out, unknownCode(d.Kind, vocabDocumentKinds, "the kind of "+d.Path, sequence, p.Path)...)
		}
	}
	return out
}

// Content says how far a reader went into a file: "checked" when the rules of
// its format were applied, "not-checked" when only the container, the seals
// and their times were verified, because this reader does not hold the rules
// of that format.
const (
	ContentChecked    = "checked"
	ContentNotChecked = "not-checked"
)

// VerifyFile verifies a file of any format of the standard. The container,
// the chain, the seals and their times are verified whatever the format. The
// content is checked for the formats this package holds the rules of (.hr);
// for any other the report says that it was not, in Content: such a file is
// never shown as wholly checked, and never refused for being of another format.
func VerifyFile(data []byte, trust Trust) *Report {
	r := Verify(data, trust)
	if len(r.Segments) == 0 {
		return r
	}
	if r.Format != HR.ID {
		// said in the report field and as a finding of the core (AOS Core, 5, rule 6)
		r.Content = ContentNotChecked
		r.Findings = append(r.Findings, Finding{Level: "warning", Code: "content-not-checked", Message: "this reader does not hold the rules of the format ." + r.Format + ": the container, the digests, the chain and the seals were verified, what the parts say was not"})
		return r
	}
	r.Content = ContentChecked
	for _, f := range CheckHR(data) {
		r.Findings = append(r.Findings, f)
		if f.Level == "error" {
			r.Valid = false
		}
	}
	return r
}

// VerifyHR verifies a .hr file: the core, then the rules of the format.
func VerifyHR(data []byte, trust Trust) *Report {
	return VerifyFile(data, trust)
}
