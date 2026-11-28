package aos

import (
	"strings"
	"testing"
)

// The parts of .hr are read by the version they declare (format .hr, section
// 9): the same person comes out of a part 0.1 and of a part 0.2.

func identityOf(t *testing.T, name string, segment int) Identity {
	t.Helper()
	file, err := Open(read(t, name))
	if err != nil {
		t.Fatal(err)
	}
	s := file.Segments[segment]
	_, header, problems := ReadHeader(s)
	if header == nil || len(problems) > 0 {
		t.Fatalf("%s: unreadable header: %v", name, problems)
	}
	for _, p := range header.Parts {
		if p.Type == PartIdentity {
			id, ok := ReadIdentity(s.File(p.Path))
			if !ok {
				t.Fatalf("%s: identity is not JSON", name)
			}
			return id
		}
	}
	t.Fatalf("%s: no identity part", name)
	return Identity{}
}

func TestTheSamePersonOutOfBothVersions(t *testing.T) {
	old := identityOf(t, "amine-benali-2026.hr", 0)
	now := identityOf(t, "amine-benali-2026-parts-0.2.hr", 0)
	if old.Version != "0.1" || now.Version != "0.2" {
		t.Fatalf("versions: %q and %q", old.Version, now.Version)
	}
	for _, id := range []Identity{old, now} {
		p := id.Person
		got := []string{p.FamilyName, p.GivenNames, p.Birth.Date, p.Birth.Place, p.Gender}
		want := []string{"Benali", "Amine", "1994-05-17", "البليدة", "M"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("version %s: got %v, want %v", id.Version, got, want)
		}
	}
	if subjectOf(old) != subjectOf(now) {
		t.Errorf("one person, two subjects: %+v %+v", subjectOf(old), subjectOf(now))
	}
	// the mixed file: a segment of each version, about one person
	if a, b := identityOf(t, "amine-benali-2028-parts-0.1-and-0.2.hr", 0), identityOf(t, "amine-benali-2028-parts-0.1-and-0.2.hr", 1); a.Version != "0.1" || b.Version != "0.2" || subjectOf(a).civil != subjectOf(b).civil {
		t.Errorf("mixed file: %s %+v, %s %+v", a.Version, subjectOf(a), b.Version, subjectOf(b))
	}
}

func TestTheDateOfBirthIsReadWhereTheVersionKeepsIt(t *testing.T) {
	cases := []struct{ part, want string }{
		{`{"type":"hr.identity","version":"0.1","person":{"familyName":"A","givenNames":"B","birth":{"date":"1990-01-02"},"birthDate":"2000-01-01"}}`, "1990-01-02"},
		{`{"type":"hr.identity","version":"0.2","person":{"familyName":"A","givenNames":"B","birthDate":"1990-01-02","birth":{"date":"2000-01-01"}}}`, "1990-01-02"},
		// a version not known here: the place of 0.2 first, that of 0.1 otherwise
		{`{"type":"hr.identity","version":"0.9","person":{"familyName":"A","givenNames":"B","birthDate":"1990-01-02"}}`, "1990-01-02"},
		{`{"type":"hr.identity","version":"0.9","person":{"familyName":"A","givenNames":"B","birth":{"date":"1990-01-02"}}}`, "1990-01-02"},
	}
	for _, c := range cases {
		id, ok := ReadIdentity([]byte(c.part))
		if !ok || id.Person.Birth.Date != c.want {
			t.Errorf("%s: got %q", c.part, id.Person.Birth.Date)
		}
	}
}

func TestAPartOfAnUnknownVersionIsKeptAndSaid(t *testing.T) {
	issuer := Party{Name: "SARL Gamma", Country: "DZ", Identifiers: []Identifier{{Scheme: "dz:nif", Value: "000016000000009"}}}
	identity := `{"type":"hr.identity","version":"0.9","person":{"familyName":"Benali","givenNames":"Amine","birthDate":"1994-05-17"}}` + "\n"
	employment := `{"type":"hr.employment","version":"0.2"}` + "\n"
	parts := []Part{
		{Path: "parts/identity.json", Type: PartIdentity, MediaType: "application/json", Data: []byte(identity)},
		{Path: "parts/employment.json", Type: PartEmployment, MediaType: "application/json", Data: []byte(employment)},
	}
	file, err := Append(nil, Draft{Format: HR, Issuer: issuer, Parts: parts, CreatedAt: parseTime("2027-01-05T09:00:00Z")})
	if err != nil {
		t.Fatal(err)
	}
	r := VerifyHR(file, Trust{})
	if !r.Valid {
		t.Fatalf("an unknown version must not be refused: %+v", r.Findings)
	}
	found := 0
	for _, f := range r.Findings {
		if f.Code == "hr-version-unknown" {
			found++
			if f.Level != "warning" || f.Path != "parts/identity.json" || !strings.Contains(f.Message, `"0.9"`) {
				t.Errorf("finding: %+v", f)
			}
		}
	}
	if found != 1 {
		t.Errorf("hr-version-unknown said %d times, want once: %+v", found, r.Findings)
	}
}
