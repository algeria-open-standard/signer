package aos

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// What a .hr file holds, for whoever looks at it or prepares a copy to share
// (the format .hr, section 10): for each segment, the employer, the parts by
// the name their writer gave them, the months whose payslips are there, and
// those payslips. Of a part that was withheld only its path and its type are
// known, as the sealed header keeps them: nothing is said of what it held.

// HRContent is the content of a .hr file, segment by segment.
type HRContent struct {
	Segments []HRSegment `json:"segments"`
}

// HRSegment is what one employer wrote.
type HRSegment struct {
	Sequence int `json:"sequence"`
	// Employer is the name the employment part gives, else the issuer of the segment.
	Employer string `json:"employer"`
	// InPost: the employment part is there and its period has no end.
	InPost   bool      `json:"inPost"`
	Parts    []HRPart  `json:"parts"`
	Payslips []Payslip `json:"payslips"`
}

// HRPart is one part of a segment, as its header lists it.
type HRPart struct {
	Path string `json:"path"`
	Type string `json:"type"`
	// There is false for a part the holder withheld.
	There bool `json:"there"`
	// Months are the months of the payslips a payroll part holds, when it is there.
	Months []string `json:"months,omitempty"`
	// ByMonth: a payroll part written for one month (it states its month).
	ByMonth bool `json:"byMonth,omitempty"`
	// Salted: a part in JSON that is there and bears a salt (AOS Core, 3.4): once
	// withheld, no guess of what it holds can be confirmed by its digest.
	Salted bool `json:"salted,omitempty"`
	// Document says what an attached file is, when the documents part of the segment is there and names it.
	Document *HRDocument `json:"document,omitempty"`
}

// HRDocument is what the documents part says of an attached file.
type HRDocument struct {
	Kind      string            `json:"kind"`
	KindLabel map[string]string `json:"kindLabel,omitempty"`
	Title     string            `json:"title"`
	IssuedOn  string            `json:"issuedOn,omitempty"`
}

// Payslip is one month of pay, as its part writes it.
type Payslip struct {
	Part        string       `json:"part"`
	Month       string       `json:"month"`
	PaidOn      string       `json:"paidOn,omitempty"`
	DaysWorked  *json.Number `json:"daysWorked,omitempty"`
	HoursWorked *json.Number `json:"hoursWorked,omitempty"`
	Currency    string       `json:"currency"`
	Lines       []PayLine    `json:"lines"`
	Totals      PayTotals    `json:"totals"`
}

// PayLine is one line of a payslip: the label as printed, and the label the
// vocabulary of the standard gives its code.
type PayLine struct {
	Code      string            `json:"code"`
	CodeLabel map[string]string `json:"codeLabel,omitempty"`
	Label     string            `json:"label"`
	Kind      string            `json:"kind"`
	Base      string            `json:"base,omitempty"`
	Rate      string            `json:"rate,omitempty"`
	Quantity  string            `json:"quantity,omitempty"`
	Amount    string            `json:"amount"`
}

// PayTotals are the totals of a payslip, each given only when the part gives it.
type PayTotals struct {
	Gross                 string `json:"gross,omitempty"`
	ContributoryBase      string `json:"contributoryBase,omitempty"`
	EmployeeContributions string `json:"employeeContributions,omitempty"`
	TaxableBase           string `json:"taxableBase,omitempty"`
	IncomeTax             string `json:"incomeTax,omitempty"`
	Net                   string `json:"net,omitempty"`
	EmployerContributions string `json:"employerContributions,omitempty"`
}

// vocabLabels gives, for each code of a vocabulary, its label by language.
func vocabLabels(file string) map[string]map[string]string {
	out := map[string]map[string]string{}
	raw, err := vocabFiles.ReadFile(vocabCopies[file])
	if err != nil {
		return out
	}
	var v struct {
		Codes []struct {
			Code  string            `json:"code"`
			Label map[string]string `json:"label"`
		} `json:"codes"`
	}
	if json.Unmarshal(raw, &v) == nil {
		for _, c := range v.Codes {
			out[c.Code] = c.Label
		}
	}
	return out
}

// a decimal or a number of a part, as a text: a part 0.1 or 0.2 writes its
// amounts as strings; whatever else is found is shown as it is written
func figure(m map[string]json.RawMessage, name string) string {
	if s, ok := textOf(m, name); ok {
		return s
	}
	raw := strings.TrimSpace(string(m[name]))
	if raw == "" || raw == "null" || strings.HasPrefix(raw, "{") || strings.HasPrefix(raw, "[") {
		return ""
	}
	return raw
}

func number(m map[string]json.RawMessage, name string) *json.Number {
	raw := strings.TrimSpace(string(m[name]))
	if raw == "" || raw[0] == '"' || raw == "null" || raw[0] == '{' || raw[0] == '[' {
		return nil
	}
	n := json.Number(raw)
	if _, err := n.Float64(); err != nil {
		return nil
	}
	return &n
}

// payslipsOf reads the payslips of one payroll part.
func payslipsOf(path string, raw []byte, labels map[string]map[string]string) (slips []Payslip, months []string, byMonth bool) {
	part := members(raw)
	if part == nil {
		return nil, nil, false
	}
	_, byMonth = textOf(part, "month")
	currency, _ := textOf(part, "currency")
	items, _ := listOf(part, "payslips")
	seen := map[string]bool{}
	for _, item := range items {
		slip := members(item)
		if slip == nil {
			continue
		}
		month, ok := textOf(slip, "month")
		if !ok {
			// the parts 0.1 named it "period"
			if month, ok = textOf(slip, "period"); !ok {
				continue
			}
		}
		p := Payslip{Part: path, Month: month, Currency: currency, Lines: []PayLine{}, DaysWorked: number(slip, "daysWorked"), HoursWorked: number(slip, "hoursWorked")}
		p.PaidOn, _ = textOf(slip, "paidOn")
		lines, _ := listOf(slip, "lines")
		for _, rawLine := range lines {
			line := members(rawLine)
			if line == nil {
				continue
			}
			l := PayLine{Base: figure(line, "base"), Rate: figure(line, "rate"), Quantity: figure(line, "quantity"), Amount: figure(line, "amount")}
			l.Code, _ = textOf(line, "code")
			l.Label, _ = textOf(line, "label")
			l.Kind, _ = textOf(line, "kind")
			l.CodeLabel = labels[l.Code]
			p.Lines = append(p.Lines, l)
		}
		if totals := members(slip["totals"]); totals != nil {
			p.Totals = PayTotals{
				Gross: figure(totals, "gross"), ContributoryBase: figure(totals, "contributoryBase"), EmployeeContributions: figure(totals, "employeeContributions"),
				TaxableBase: figure(totals, "taxableBase"), IncomeTax: figure(totals, "incomeTax"), Net: figure(totals, "net"), EmployerContributions: figure(totals, "employerContributions"),
			}
		}
		slips = append(slips, p)
		if !seen[month] {
			seen[month] = true
			months = append(months, month)
		}
	}
	sort.Strings(months)
	return slips, months, byMonth
}

// DescribeHR says what a .hr file holds. It gives nil for a file that is not
// a readable .hr file.
func DescribeHR(data []byte) *HRContent {
	file, err := Open(data)
	if err != nil || file.Format != HR.ID {
		return nil
	}
	payLabels := vocabLabels(vocabPayElements)
	kindLabels := vocabLabels(vocabDocumentKinds)
	out := &HRContent{Segments: []HRSegment{}}
	for _, s := range file.Segments {
		_, header, problems := ReadHeader(s)
		if header == nil || len(problems) > 0 {
			continue
		}
		seg := HRSegment{Sequence: s.Sequence, Employer: header.Issuer.Name, Parts: []HRPart{}, Payslips: []Payslip{}}
		// what the documents part says of each attached file, when it is there
		documents := map[string]*HRDocument{}
		for _, p := range header.Parts {
			if p.Type != PartDocuments {
				continue
			}
			list, _ := listOf(members(s.File(p.Path)), "documents")
			for _, item := range list {
				d := members(item)
				path, ok := textOf(d, "path")
				if !ok {
					continue
				}
				doc := &HRDocument{}
				doc.Kind, _ = textOf(d, "kind")
				doc.Title, _ = textOf(d, "title")
				doc.IssuedOn, _ = textOf(d, "issuedOn")
				doc.KindLabel = kindLabels[doc.Kind]
				documents[path] = doc
			}
		}
		for _, p := range header.Parts {
			raw := s.File(p.Path)
			part := HRPart{Path: p.Path, Type: p.Type, There: raw != nil, Document: documents[p.Path]}
			if raw != nil && p.Type != "file" {
				salt, _ := textOf(members(raw), "salt")
				part.Salted = salt != ""
			}
			if raw != nil && p.Type == PartPayroll {
				slips, months, byMonth := payslipsOf(p.Path, raw, payLabels)
				part.Months, part.ByMonth = months, byMonth
				seg.Payslips = append(seg.Payslips, slips...)
			}
			if raw != nil && p.Type == PartEmployment {
				m := members(raw)
				if employer := members(m["employer"]); employer != nil {
					if name, ok := textOf(employer, "name"); ok && name != "" {
						seg.Employer = name
					}
				}
				// 0.2 keeps the span in period; 0.1 in hiredOn and leftOn
				if period := members(m["period"]); period != nil {
					seg.InPost = strings.TrimSpace(string(period["to"])) == "null"
				} else if _, has := m["hiredOn"]; has {
					left := strings.TrimSpace(string(m["leftOn"]))
					seg.InPost = left == "" || left == "null"
				}
			}
			seg.Parts = append(seg.Parts, part)
		}
		sort.SliceStable(seg.Payslips, func(i, j int) bool { return seg.Payslips[i].Month < seg.Payslips[j].Month })
		out.Segments = append(out.Segments, seg)
	}
	return out
}

var monthForm = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`)

// KeepMonths says what to withhold from a .hr file so that, of its payslips,
// only those of the given months stay: the list Withhold takes. A part that
// holds one of those months together with others cannot be cut: it was
// written by year, and is given whole or not at all. The other parts are not
// touched. It follows keepMonths of the reference implementation.
func KeepMonths(data []byte, months []string) ([]Drop, error) {
	keep := map[string]bool{}
	for _, m := range months {
		if !monthForm.MatchString(m) {
			return nil, fmt.Errorf("%s: a month is written YYYY-MM", m)
		}
		keep[m] = true
	}
	content := DescribeHR(data)
	if content == nil {
		return nil, refuse("not a readable .hr file")
	}
	drop := []Drop{}
	found := map[string]bool{}
	for _, s := range content.Segments {
		for _, p := range s.Parts {
			if p.Type != PartPayroll || !p.There {
				continue
			}
			wanted := 0
			for _, m := range p.Months {
				if keep[m] {
					wanted++
					found[m] = true
				}
			}
			switch {
			case wanted == 0:
				drop = append(drop, Drop{Sequence: s.Sequence, Path: p.Path})
			case wanted < len(p.Months):
				return nil, &ByYearError{Sequence: s.Sequence, Path: p.Path, Months: p.Months}
			}
		}
	}
	missing := []string{}
	for m := range keep {
		if !found[m] {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("the file holds no payslip of %s", strings.Join(missing, ", "))
	}
	return drop, nil
}

// ByYearError says that a payroll part holds a month to keep together with
// others: a part is given whole, so it cannot be cut.
type ByYearError struct {
	Sequence int
	Path     string
	Months   []string
}

func (e *ByYearError) Error() string {
	return fmt.Sprintf("segment %d, %s holds %s together: it was written by year, and can only be given whole or withheld whole", e.Sequence, e.Path, strings.Join(e.Months, ", "))
}
