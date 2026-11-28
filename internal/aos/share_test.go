package aos

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

// A copy to share (the format .hr, section 10): what is kept and what is
// withheld, held to the examples of the standard.

func entriesOf(t *testing.T, data []byte) []Entry {
	t.Helper()
	entries, err := ReadZip(data, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestTheCopyOfTheLastThreeMonthsIsTheExampleToTheByte(t *testing.T) {
	whole := read(t, "amine-benali-2032-by-month.hr")
	drop, err := KeepMonths(whole, []string{"2032-04", "2032-05", "2032-06"})
	if err != nil {
		t.Fatal(err)
	}
	drop = append(drop, Drop{Sequence: 1, Path: "parts/leave.json"})
	copied, err := Withhold(whole, drop)
	if err != nil {
		t.Fatal(err)
	}
	got, want := entriesOf(t, copied), entriesOf(t, read(t, "amine-benali-2032-by-month-last-three.hr"))
	if len(got) != len(want) {
		t.Fatalf("the copy has %d entries, the example %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Fatalf("entry %d: %s differs from the example's %s", i, got[i].Name, want[i].Name)
		}
	}
	// the header and the seals are those of the whole file: the seal and its receipt still hold
	whole1 := entriesOf(t, whole)
	for _, name := range []string{"segments/0001/segment.json", "segments/0001/seals.json"} {
		var a, b []byte
		for _, e := range whole1 {
			if e.Name == name {
				a = e.Data
			}
		}
		for _, e := range got {
			if e.Name == name {
				b = e.Data
			}
		}
		if a == nil || !bytes.Equal(a, b) {
			t.Fatalf("%s is not that of the whole file", name)
		}
	}
	// and the original was not touched
	if !bytes.Equal(whole, read(t, "amine-benali-2032-by-month.hr")) {
		t.Fatal("the file that was opened changed")
	}
}

func TestWhatACopyShows(t *testing.T) {
	content := DescribeHR(read(t, "amine-benali-2032-by-month-last-three.hr"))
	if content == nil || len(content.Segments) != 1 {
		t.Fatalf("the copy was not read: %+v", content)
	}
	s := content.Segments[0]
	if s.Employer != "SARL Atlas Conseil" || !s.InPost {
		t.Fatalf("the employer in post: %+v", s)
	}
	months, withheld := []string{}, []string{}
	for _, p := range s.Parts {
		if !p.There {
			withheld = append(withheld, p.Path)
			if len(p.Months) > 0 {
				t.Fatalf("%s was withheld and months are said of it", p.Path)
			}
		}
		months = append(months, p.Months...)
	}
	if !reflect.DeepEqual(months, []string{"2032-04", "2032-05", "2032-06"}) {
		t.Fatalf("the months that are there: %v", months)
	}
	if !reflect.DeepEqual(withheld, []string{"parts/payroll/2032-01.json", "parts/payroll/2032-02.json", "parts/payroll/2032-03.json", "parts/leave.json"}) {
		t.Fatalf("the parts withheld: %v", withheld)
	}
	if len(s.Payslips) != 3 || s.Payslips[0].Month != "2032-04" || s.Payslips[0].Totals.Net != "157527.50" || s.Payslips[0].Currency != "DZD" {
		t.Fatalf("the payslips: %+v", s.Payslips)
	}
	line := s.Payslips[0].Lines[0]
	if line.Code != "base-salary" || line.Amount != "175000.00" || line.CodeLabel["en"] != "Base salary" || line.CodeLabel["ar"] == "" {
		t.Fatalf("the first line, with the label of its code: %+v", line)
	}
	// what an attached file is, as the documents part names it
	var statement *HRDocument
	for _, p := range s.Parts {
		if p.Path == "files/salary-statement.pdf" {
			statement = p.Document
		}
	}
	if statement == nil || statement.Kind != "salary-statement" || statement.KindLabel["en"] == "" {
		t.Fatalf("the attached statement: %+v", statement)
	}
}

func TestAPartByYearCannotBeCut(t *testing.T) {
	// the payslips of 2026 are one part: May and June together
	data := read(t, "amine-benali-2026.hr")
	_, err := KeepMonths(data, []string{"2026-06"})
	var byYear *ByYearError
	if !errors.As(err, &byYear) || byYear.Path != "parts/payroll/2026.json" || len(byYear.Months) != 2 {
		t.Fatalf("a month of a part by year: %v", err)
	}
	// given whole, it is kept; a month the file does not hold is said
	if drop, err := KeepMonths(data, []string{"2026-05", "2026-06"}); err != nil || len(drop) != 0 {
		t.Fatalf("both months of the part: %v %v", drop, err)
	}
	if _, err := KeepMonths(data, []string{"2026-01"}); err == nil {
		t.Fatal("a month the file does not hold was accepted")
	}
	if _, err := KeepMonths(data, []string{"June"}); err == nil {
		t.Fatal("a month that is not written YYYY-MM was accepted")
	}
}

func TestAHeaderOrItsSealsAreNeverWithheld(t *testing.T) {
	data := read(t, "amine-benali-2032-by-month.hr")
	for _, path := range []string{"segment.json", "seals.json"} {
		if _, err := Withhold(data, []Drop{{Sequence: 1, Path: path}}); err == nil {
			t.Fatalf("%s was withheld", path)
		}
	}
}

func TestACopyIsJudgedAsTheWholeFile(t *testing.T) {
	whole := read(t, "amine-benali-2032-by-month.hr")
	drop, _ := KeepMonths(whole, []string{"2032-06"})
	copied, err := Withhold(whole, append(drop, Drop{Sequence: 1, Path: "parts/documents.json"}, Drop{Sequence: 1, Path: "files/salary-statement.pdf"}))
	if err != nil {
		t.Fatal(err)
	}
	a, b := VerifyHR(whole, Trust{}), VerifyHR(copied, Trust{})
	if a.Valid != b.Valid || a.Sealed != b.Sealed || a.Integrity != b.Integrity || a.Chain != b.Chain || !b.Valid {
		t.Fatalf("the copy is not judged as the whole file: %+v / %+v", a, b)
	}
}
