package aos

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The published examples of the standard are its test vectors, and each
// format says in examples/vectors.json what a conforming reader says of each
// one. This package is held to those files, not to a table of its own. They
// are copied into testdata by scripts/vectors.sh.

// A vector of the standard: one example file, and what a conforming reader
// says of it (formats/<format>/examples/vectors.json).
type vector struct {
	File   string `json:"file"`
	Expect struct {
		Valid     bool   `json:"valid"`
		Sealed    string `json:"sealed"`
		Integrity string `json:"integrity"`
		Chain     string `json:"chain"`
		Origin    string `json:"origin"`
		Segments  []struct {
			Sequence int    `json:"sequence"`
			Sealing  string `json:"sealing"`
			Seals    []struct {
				Time *string `json:"time"`
				At   string  `json:"at"`
			} `json:"seals"`
		} `json:"segments"`
		Findings []struct {
			Code    string `json:"code"`
			Level   string `json:"level"`
			Segment *int   `json:"segment"`
		} `json:"findings"`
	} `json:"expect"`
}

type vectorFile struct {
	Format  string   `json:"format"`
	Trust   string   `json:"trust"`
	Vectors []vector `json:"vectors"`
}

func vectorsOf(t *testing.T, dir string) (vectorFile, Trust) {
	t.Helper()
	var set vectorFile
	if err := json.Unmarshal(read(t, filepath.Join(dir, "vectors.json")), &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Vectors) == 0 || set.Trust == "" {
		t.Fatalf("%s/vectors.json holds no vector or names no trust store", dir)
	}
	var store Trust
	if err := json.Unmarshal(read(t, filepath.Join(dir, set.Trust)), &store); err != nil {
		t.Fatal(err)
	}
	return set, store
}

// What a vector holds of a verdict, written the same way for what the vector
// expects and for what this package says, so that the two compare as text:
// the four answers beside "valid", each segment with its state and the time of
// each of its seals, and the findings by segment, code and level. "only" says
// which findings count: all of them, or those of the core.
func expected(v vector, only func(code string) bool) string {
	lines := []string{fmt.Sprintf("sealed=%s integrity=%s chain=%s origin=%s", v.Expect.Sealed, v.Expect.Integrity, v.Expect.Chain, v.Expect.Origin)}
	for _, s := range v.Expect.Segments {
		times := []string{}
		for _, x := range s.Seals {
			time := "none"
			if x.Time != nil {
				time = *x.Time
			}
			times = append(times, strings.TrimSpace(time+" "+x.At))
		}
		lines = append(lines, fmt.Sprintf("segment %d %s [%s]", s.Sequence, s.Sealing, strings.Join(times, "; ")))
	}
	found := []string{}
	for _, f := range v.Expect.Findings {
		if !only(f.Code) {
			continue
		}
		segment := 0
		if f.Segment != nil {
			segment = *f.Segment
		}
		found = append(found, fmt.Sprintf("%04d %s %s", segment, f.Code, f.Level))
	}
	sort.Strings(found)
	return strings.Join(append(lines, found...), "\n")
}

func said(r *Report, only func(code string) bool) string {
	lines := []string{fmt.Sprintf("sealed=%s integrity=%s chain=%s origin=%s", r.Sealed, r.Integrity, r.Chain, r.Origin)}
	for _, s := range r.Segments {
		times := []string{}
		for _, x := range s.Seals {
			time := "none"
			if x.Time != nil {
				time = x.Time.Status
				// a vector gives the moment of a time that is more than declared
				if x.Time.Status != "declared" {
					time += " " + x.Time.At
				}
			}
			times = append(times, time)
		}
		lines = append(lines, fmt.Sprintf("segment %d %s [%s]", s.Sequence, s.Sealing, strings.Join(times, "; ")))
	}
	found := []string{}
	for _, f := range r.Findings {
		if only(f.Code) {
			found = append(found, fmt.Sprintf("%04d %s %s", f.Segment, f.Code, f.Level))
		}
	}
	sort.Strings(found)
	return strings.Join(append(lines, found...), "\n")
}

// The format this package checks in full: on every vector of .hr it gives the
// five answers, the state of each segment with the time of each seal, and the
// findings by code, level and segment that the standard expects.
func TestTheVectorsOfTheStandard(t *testing.T) {
	set, trust := vectorsOf(t, ".")
	if set.Format != "hr" || len(trust.Keys) != 4 || len(trust.Directories) != 1 {
		t.Fatalf("the vectors of .hr: format %q, %d keys, %d directories", set.Format, len(trust.Keys), len(trust.Directories))
	}
	every := func(string) bool { return true }
	for _, v := range set.Vectors {
		r := VerifyFile(read(t, v.File), trust)
		if r.Content != ContentChecked {
			t.Errorf("%s: the content of a .hr file is said %q", v.File, r.Content)
		}
		if r.Valid != v.Expect.Valid {
			t.Errorf("%s: valid %v, the standard says %v", v.File, r.Valid, v.Expect.Valid)
		}
		if got, want := said(r, every), expected(v, every); got != want {
			t.Errorf("%s:\n--- this package\n%s\n--- the standard\n%s", v.File, got, want)
		}
	}
	// every example copied here is a vector, and every vector is here
	files, _ := filepath.Glob(filepath.Join("testdata", "*.hr"))
	if len(files) != len(set.Vectors) {
		t.Errorf("%d .hr files in testdata, %d vectors: run scripts/vectors.sh", len(files), len(set.Vectors))
	}
}

// The other formats: this package does not hold their rules. It verifies their
// container, their chain, their seals and the time of each seal, and says that
// the content was not checked. On their vectors it must give what the core
// gives: the four answers of the core, each segment, and the findings of the
// core. "valid" is compared when no finding of the format itself makes the
// file invalid; when one does, this package must find the file valid, since
// the container is sound, and must say that the content was not checked.
func TestTheContainerOfTheOtherFormats(t *testing.T) {
	for _, format := range []string{"firm", "books", "invoice"} {
		set, trust := vectorsOf(t, format)
		if set.Format != format {
			t.Fatalf("testdata/%s/vectors.json is of format %q", format, set.Format)
		}
		// a finding of the core: not one of the format, and not one of the common blocks, which read the content
		// content-not-checked is what this reader says of itself: the reference, which holds the rules of every format, never says it
		core := func(code string) bool {
			return !strings.HasPrefix(code, format+"-") && code != "identifier-form" && code != "code-unknown" && code != "content-not-checked"
		}
		for _, v := range set.Vectors {
			r := VerifyFile(read(t, filepath.Join(format, v.File)), trust)
			if r.Format != format || r.Content != ContentNotChecked {
				t.Errorf("%s: format %q, content %q", v.File, r.Format, r.Content)
			}
			warned := 0
			for _, f := range r.Findings {
				if f.Code == "content-not-checked" && f.Level == "warning" {
					warned++
				}
			}
			if warned != 1 {
				t.Errorf("%s: the warning content-not-checked is said %d times", v.File, warned)
			}
			want := true
			for _, f := range v.Expect.Findings {
				if f.Level == "error" && core(f.Code) {
					want = false
				}
			}
			if r.Valid != want {
				t.Errorf("%s: valid %v, the core of the standard says %v", v.File, r.Valid, want)
			}
			if got, want := said(r, core), expected(v, core); got != want {
				t.Errorf("%s:\n--- this package\n%s\n--- the standard\n%s", v.File, got, want)
			}
		}
		files, _ := filepath.Glob(filepath.Join("testdata", format, "*."+format))
		if len(files) != len(set.Vectors) {
			t.Errorf("%d .%s files in testdata, %d vectors: run scripts/vectors.sh", len(files), format, len(set.Vectors))
		}
	}
}

// A code a vocabulary does not hold is said and the file is not refused; a
// code of the writer's own (x-…) is not reported.
func TestACodeTheVocabularyDoesNotHold(t *testing.T) {
	issuer := Party{Name: "SARL Gamma", Country: "DZ", Identifiers: []Identifier{{Scheme: "dz:nif", Value: "000016000000009"}}}
	payroll := `{"type":"hr.payroll","version":"0.2","year":2027,"currency":"DZD","payslips":[{"month":"2027-01","lines":[{"code":"base-salary"},{"code":"x-gamma-bonus"},{"code":"night-shift-2031"}]}]}`
	documents := func(version string) string {
		return `{"type":"hr.documents","version":"` + version + `","documents":[{"kind":"work-certificate","path":"files/a.pdf"},{"kind":"medal","path":"files/b.pdf"}]}`
	}
	file := func(version string) []byte {
		data, err := Append(nil, Draft{Format: HR, Issuer: issuer, CreatedAt: parseTime("2027-02-01T09:00:00Z"), Parts: []Part{
			{Path: "parts/identity.json", Type: PartIdentity, MediaType: "application/json", Data: []byte(`{"type":"hr.identity","version":"0.2","person":{"familyName":"Oukaci","givenNames":"Nadir","birthDate":"1994-05-17"}}`)},
			{Path: "parts/employment.json", Type: PartEmployment, MediaType: "application/json", Data: []byte(`{"type":"hr.employment","version":"0.2"}`)},
			{Path: "parts/payroll/2027.json", Type: PartPayroll, MediaType: "application/json", Data: []byte(payroll)},
			{Path: "parts/documents.json", Type: PartDocuments, MediaType: "application/json", Data: []byte(documents(version))},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	about := func(r *Report) string {
		out := []string{}
		for _, f := range r.Findings {
			if f.Code == "code-unknown" {
				out = append(out, f.Path+" "+f.Level)
				if !strings.Contains(f.Message, "night-shift-2031") && !strings.Contains(f.Message, "medal") {
					t.Errorf("the finding does not name the code: %s", f.Message)
				}
			}
		}
		return strings.Join(out, ",")
	}
	r := VerifyFile(file("0.2"), Trust{})
	if !r.Valid || about(r) != "parts/payroll/2027.json warning,parts/documents.json warning" {
		t.Fatalf("parts 0.2: valid %v, %s", r.Valid, about(r))
	}
	// the kinds of documents are a closed list in 0.1: its schema judges them, not the vocabulary
	if r := VerifyFile(file("0.1"), Trust{}); about(r) != "parts/payroll/2027.json warning" {
		t.Fatalf("documents 0.1: %s", about(r))
	}
}

// Rule 6 of the format: a payslip is of the year its part states, and of its
// month when the part states one, and that month is of that year. The vectors
// hold the rule of one payslip per month; this holds the other.
func TestThePayslipsOfAPartAreOfItsYearAndItsMonth(t *testing.T) {
	issuer := Party{Name: "SARL Gamma", Country: "DZ", Identifiers: []Identifier{{Scheme: "dz:nif", Value: "000016000000009"}}}
	file := func(payroll string) []byte {
		data, err := Append(nil, Draft{Format: HR, Issuer: issuer, CreatedAt: parseTime("2032-07-05T09:00:00Z"), Parts: []Part{
			{Path: "parts/identity.json", Type: PartIdentity, MediaType: "application/json", Data: []byte(`{"type":"hr.identity","version":"0.2","person":{"familyName":"Oukaci","givenNames":"Nadir","birthDate":"1994-05-17"}}`)},
			{Path: "parts/employment.json", Type: PartEmployment, MediaType: "application/json", Data: []byte(`{"type":"hr.employment","version":"0.2"}`)},
			{Path: "parts/payroll/part.json", Type: PartPayroll, MediaType: "application/json", Data: []byte(payroll)},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, c := range []struct{ what, payroll, want string }{
		{"by year, in the year", `{"type":"hr.payroll","version":"0.2","year":2032,"payslips":[{"month":"2032-05"},{"month":"2032-06"}]}`, ""},
		{"by month, that month", `{"type":"hr.payroll","version":"0.2","year":2032,"month":"2032-06","payslips":[{"month":"2032-06"}]}`, ""},
		{"by year, another year", `{"type":"hr.payroll","version":"0.2","year":2032,"payslips":[{"month":"2031-12"}]}`, "hr-payroll-month"},
		{"by month, another month", `{"type":"hr.payroll","version":"0.2","year":2032,"month":"2032-06","payslips":[{"month":"2032-05"}]}`, "hr-payroll-month"},
		{"a month that is not of the year", `{"type":"hr.payroll","version":"0.2","year":2032,"month":"2031-06","payslips":[]}`, "hr-payroll-month"},
		{"twice in one part", `{"type":"hr.payroll","version":"0.2","year":2032,"payslips":[{"month":"2032-06"},{"month":"2032-06"}]}`, "hr-payslip-duplicate"},
		{"parts 0.1 are not judged by these rules", `{"type":"hr.payroll","version":"0.1","year":2032,"payslips":[{"period":"2031-06"},{"period":"2031-06"}]}`, ""},
	} {
		r := VerifyFile(file(c.payroll), Trust{})
		got := []string{}
		for _, f := range r.Findings {
			if f.Level == "error" {
				got = append(got, f.Code)
			}
		}
		if strings.Join(got, ",") != c.want || r.Valid != (c.want == "") {
			t.Errorf("%s: errors %v, valid %v; want %q", c.what, got, r.Valid, c.want)
		}
	}
}
