package aos

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// An AOS file: a chain of sealed segments in a ZIP container (AOS Core,
// sections 3 and 4).
//
//	mimetype                       the kind of file
//	segments/0001/segment.json     the header of a segment
//	segments/0001/seals.json       the seals over the bytes of that header
//	segments/0001/parts/…          the data
//	segments/0001/files/…          attached documents
//	segments/0002/…                what the next issuer added
//
// A segment is never rewritten. Whoever adds one leaves the earlier ones byte
// for byte as received, and names the digest of the one before in its own
// header: its seal then covers its own data and the chain it received.

// Version is the version of the core this package implements. Seals and trust
// are numbered apart from it: SealsVersion.
const Version = "0.2"

// SealsVersion is the version of AOS Seals and AOS Trust this package implements.
const SealsVersion = "0.3"

// readable are the versions of the core this package reads: a 0.1 header says
// nothing of the seals of the segment before it, and is read all the same.
var readable = map[string]bool{"0.1": true, "0.2": true}

// The states of a segment as to its seals.
const (
	Sealed     = "sealed"
	Unsealed   = "unsealed"
	Invalid    = "invalid"
	NotChecked = "not-checked"
)

// MediaType is the type of a file of a format.
func MediaType(format string) string { return "application/vnd.aos." + format + "+zip" }

var (
	digestForm   = regexp.MustCompile(`^sha-(256|384|512):[0-9a-f]+$`)
	mediaForm    = regexp.MustCompile(`^application/vnd\.aos\.([a-z][a-z0-9-]*)\+zip$`)
	segmentEntry = regexp.MustCompile(`^segments/(\d{4})/(.+)$`)
	partPath     = regexp.MustCompile(`^(parts|files)/`)
)

// Identifier names a party by a number an organisation gave it.
type Identifier struct {
	Scheme string `json:"scheme"`
	Value  string `json:"value"`
}

// Party is an issuer, or the holder of a key.
type Party struct {
	Name        string       `json:"name"`
	Country     string       `json:"country"`
	Identifiers []Identifier `json:"identifiers"`
}

// Format names the format of a segment.
type Format struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Profile string `json:"profile,omitempty"`
}

// Producer is the software that wrote a segment.
type Producer struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// PreviousSeal is what an issuer saw of a seal it builds on, on the day it did.
type PreviousSeal struct {
	KeyID         *string `json:"keyId"`
	Cryptographic string  `json:"cryptographic"`
	Trust         string  `json:"trust"`
}

// Previous names the segment a segment follows.
type Previous struct {
	Sequence int    `json:"sequence"`
	Digest   string `json:"digest"`
	// Sealing is what the issuer saw of the seals of the segment it follows:
	// sealed, unsealed or not-checked. Required since 0.2.
	Sealing   string         `json:"sealing,omitempty"`
	CheckedAt string         `json:"checkedAt,omitempty"`
	Seals     []PreviousSeal `json:"seals,omitempty"`
}

// PartEntry lists one part in a header.
type PartEntry struct {
	Path      string `json:"path"`
	Type      string `json:"type"`
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	Digest    string `json:"digest"`
}

// Header is segment.json. Previous is nil for a first segment.
type Header struct {
	AOS       string      `json:"aos"`
	Format    Format      `json:"format"`
	Sequence  int         `json:"sequence"`
	ID        string      `json:"id"`
	CreatedAt string      `json:"createdAt"`
	Issuer    Party       `json:"issuer"`
	Producer  *Producer   `json:"producer,omitempty"`
	Previous  *Previous   `json:"previous"`
	Parts     []PartEntry `json:"parts"`
}

// Segment is one segment of an opened file: the files of its folder, by their
// path inside it, in the order of the archive.
type Segment struct {
	Sequence int
	Files    []Entry
}

// Dir is the folder of the segment in the archive.
func (s *Segment) Dir() string { return fmt.Sprintf("segments/%04d", s.Sequence) }

// File gives a file of the segment; nil when it is not there.
func (s *Segment) File(path string) []byte {
	for _, f := range s.Files {
		if f.Name == path {
			return f.Data
		}
	}
	return nil
}

// File is an opened AOS file, not yet judged.
type File struct {
	Format    string
	MediaType string
	Segments  []*Segment
}

// Open opens an archive into its segments, without judging them. It returns a
// *ContainerError on a container the standard refuses.
func Open(data []byte) (*File, error) {
	entries, err := ReadZip(data, DefaultLimits)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 || entries[0].Name != "mimetype" {
		return nil, refuse(`the first entry must be "mimetype"`)
	}
	kind := string(entries[0].Data)
	m := mediaForm.FindStringSubmatch(kind)
	if m == nil {
		if len(kind) > 80 {
			kind = kind[:80]
		}
		return nil, refuse("not an AOS file: %q", kind)
	}
	file := &File{Format: m[1], MediaType: kind}
	bySequence := map[int]*Segment{}
	for _, e := range entries[1:] {
		s := segmentEntry.FindStringSubmatch(e.Name)
		if s == nil {
			return nil, refuse("unexpected entry: %s", e.Name)
		}
		sequence, _ := strconv.Atoi(s[1])
		seg := bySequence[sequence]
		if seg == nil {
			seg = &Segment{Sequence: sequence}
			bySequence[sequence] = seg
			file.Segments = append(file.Segments, seg)
		}
		seg.Files = append(seg.Files, Entry{Name: s[2], Data: e.Data})
	}
	if len(file.Segments) == 0 {
		return nil, refuse("the file holds no segment")
	}
	// in the order of their rank, whatever the order of the archive
	for i := 1; i < len(file.Segments); i++ {
		for j := i; j > 0 && file.Segments[j-1].Sequence > file.Segments[j].Sequence; j-- {
			file.Segments[j-1], file.Segments[j] = file.Segments[j], file.Segments[j-1]
		}
	}
	return file, nil
}

func identifiersOf(items []json.RawMessage) []Identifier {
	out := []Identifier{}
	for _, item := range items {
		m := members(item)
		scheme, _ := textOf(m, "scheme")
		value, _ := textOf(m, "value")
		out = append(out, Identifier{Scheme: scheme, Value: value})
	}
	return out
}

// ReadHeader parses the header of a segment and says what is wrong with its
// shape (nothing when it is sound). The header is nil when it is not a JSON
// object, or when an object in it holds the same member twice.
func ReadHeader(s *Segment) (raw []byte, header *Header, problems []string) {
	raw = s.File("segment.json")
	if raw == nil {
		return nil, nil, []string{"segment.json is missing"}
	}
	if problem := jsonProblem(raw); problem != "" {
		return raw, nil, []string{"segment.json: " + problem}
	}
	fields := members(raw)
	if fields == nil {
		return raw, nil, []string{"segment.json is not an object"}
	}
	h := &Header{}
	need := func(ok bool, what string) {
		if !ok {
			problems = append(problems, what)
		}
	}
	// a field of the wrong type must not hide the others: each one is read alone
	h.AOS, _ = textOf(fields, "aos")
	need(readable[h.AOS], fmt.Sprintf(`"aos" must be %q`, Version))

	format := members(fields["format"])
	id, hasID := textOf(format, "id")
	version, hasVersion := textOf(format, "version")
	profile, _ := textOf(format, "profile")
	h.Format = Format{ID: id, Version: version, Profile: profile}
	need(hasID && hasVersion, `"format" must give an id and a version`)

	rank, whole := wholeNumber(fields["sequence"])
	h.Sequence = int(rank)
	need(whole && h.Sequence == s.Sequence, fmt.Sprintf(`"sequence" must be %d, the number of its folder`, s.Sequence))
	h.ID, _ = textOf(fields, "id")
	need(h.ID != "", `"id" is missing`)
	h.CreatedAt, _ = textOf(fields, "createdAt")
	need(utcForm.MatchString(h.CreatedAt), `"createdAt" must be a date and time in UTC, like 2026-06-30T15:00:00Z`)

	issuer := members(fields["issuer"])
	name, hasName := textOf(issuer, "name")
	country, _ := textOf(issuer, "country")
	identifiers, hasIdentifiers := listOf(issuer, "identifiers")
	h.Issuer = Party{Name: name, Country: country, Identifiers: identifiersOf(identifiers)}
	need(hasName && hasIdentifiers, `"issuer" must give a name and identifiers`)

	if producer := members(fields["producer"]); producer != nil {
		p := &Producer{}
		p.Name, _ = textOf(producer, "name")
		p.Version, _ = textOf(producer, "version")
		h.Producer = p
	}

	switch v, has := fields["previous"]; {
	case !has:
		need(false, `"previous" must be null or name a sequence and a digest`)
	case string(bytes.TrimSpace(v)) == "null":
	default:
		previous := members(v)
		rank, whole := wholeNumber(previous["sequence"])
		p := &Previous{Sequence: int(rank)}
		p.Digest, _ = textOf(previous, "digest")
		p.CheckedAt, _ = textOf(previous, "checkedAt")
		// since 0.2 a segment says whether the one before it bore a seal: without that, a seal could be removed unnoticed
		said, hasSaid := textOf(previous, "sealing")
		p.Sealing = said
		if previous != nil {
			if _, there := previous["sealing"]; !there {
				need(h.AOS == "0.1", `"previous.sealing" must be "sealed", "unsealed" or "not-checked"`)
			} else {
				need(hasSaid && (said == Sealed || said == Unsealed || said == NotChecked), `"previous.sealing" must be "sealed", "unsealed" or "not-checked"`)
			}
		}
		seals, _ := listOf(previous, "seals")
		for _, item := range seals {
			m := members(item)
			seen := PreviousSeal{}
			if kid, ok := textOf(m, "keyId"); ok {
				seen.KeyID = &kid
			}
			seen.Cryptographic, _ = textOf(m, "cryptographic")
			seen.Trust, _ = textOf(m, "trust")
			p.Seals = append(p.Seals, seen)
		}
		// kept even when it is not sound, so that the chain can still be told as broken
		h.Previous = p
		need(previous != nil && whole && digestForm.MatchString(p.Digest), `"previous" must be null or name a sequence and a digest`)
	}

	parts, isList := listOf(fields, "parts")
	need(isList, `"parts" must be a list`)
	seen := map[string]bool{}
	for _, item := range parts {
		m := members(item)
		entry := PartEntry{Size: -1}
		entry.Path, _ = textOf(m, "path")
		entry.MediaType, _ = textOf(m, "mediaType")
		entry.Digest, _ = textOf(m, "digest")
		kind, hasType := textOf(m, "type")
		entry.Type = kind
		if size, whole := wholeNumber(m["size"]); whole && size >= 0 {
			entry.Size = size
		}
		need(SafePath(entry.Path) && partPath.MatchString(entry.Path), fmt.Sprintf("part path not allowed: %q", entry.Path))
		need(!seen[entry.Path], "part listed twice: "+entry.Path)
		seen[entry.Path] = true
		need(hasType && entry.Size >= 0 && digestForm.MatchString(entry.Digest), fmt.Sprintf("part %s: type, size and digest are required", entry.Path))
		h.Parts = append(h.Parts, entry)
	}
	return raw, h, problems
}

// wholeNumber reads a JSON number that is a whole number; a number written as
// a string, or with a fraction, is not one. "2.0" is the number two.
func wholeNumber(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" || strings.HasPrefix(text, "\"") {
		return 0, false
	}
	if n, err := strconv.ParseInt(text, 10, 64); err == nil {
		return n, true
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 1<<52 {
		return 0, false
	}
	return int64(f), true
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// readSeals reads the seals file of a segment without judging the seals:
// absent (the segment is unsealed), the entries of "signatures", or what is
// wrong with a seals.json that is not what the standard describes. An empty
// list is malformed: a segment without a seal has no seals.json.
func readSeals(s *Segment) (present bool, entries []SealEntry, problem string) {
	data := s.File("seals.json")
	if data == nil {
		return false, nil, ""
	}
	if p := jsonProblem(data); p != "" {
		return true, nil, "seals.json: " + p
	}
	items, ok := listOf(members(data), "signatures")
	if !ok || len(items) == 0 {
		return true, nil, `seals.json must hold a list "signatures" of at least one seal`
	}
	for _, item := range items {
		m := members(item)
		entry := SealEntry{Header: m["header"]}
		protected, hasProtected := textOf(m, "protected")
		signature, hasSignature := textOf(m, "signature")
		if m == nil || !hasProtected || !hasSignature {
			return true, nil, `each seal must hold "protected" and "signature"`
		}
		entry.Protected, entry.Signature = protected, signature
		entries = append(entries, entry)
	}
	return true, entries, ""
}

// SealingOf gives the state of a segment as to its seals, cryptography only:
// sealed (a seal of the issuer verifies and none fails), unsealed (no
// seals.json) or invalid. The checks are those of each entry.
func SealingOf(s *Segment, raw []byte) (state, problem string, checks []SealCheck) {
	present, entries, problem := readSeals(s)
	if !present {
		return Unsealed, "", nil
	}
	if problem != "" {
		return Invalid, problem, nil
	}
	ofIssuer, all := false, true
	for _, entry := range entries {
		check := CheckSeal(raw, entry)
		checks = append(checks, check)
		if !check.Valid {
			all = false
		} else if check.Kind == "seal" && check.Role == "issuer" {
			ofIssuer = true
		}
	}
	if ofIssuer && all {
		return Sealed, "", checks
	}
	return Invalid, "", checks
}

// Part is a part to put in a new segment.
type Part struct {
	Path      string // "parts/…" or "files/…"
	Type      string
	MediaType string
	Data      []byte
}

// Draft is a segment to add.
type Draft struct {
	Format    Format
	Issuer    Party
	Producer  *Producer
	Parts     []Part
	CreatedAt time.Time
	// ID is the identifier of the segment; a random one is drawn when empty.
	ID string
	// Seed is the Ed25519 seed of the issuer. Without it the segment is written
	// unsealed: its issuer may seal it afterwards with SealLast.
	Seed []byte
	// Trust is the issuer's own trust store: what it finds of the seals it
	// builds on is written in its header.
	Trust Trust
}

// sealsFile writes the seals.json of a header sealed by one issuer.
func sealsFile(raw, seed []byte) ([]byte, error) {
	entry, err := Seal(raw, seed, "seal", "issuer")
	if err != nil {
		return nil, err
	}
	return pretty(struct {
		Signatures []SealEntry `json:"signatures"`
	}{[]SealEntry{entry}})
}

// Append adds a segment to a file, or starts a file when earlier is nil. The
// earlier segments are copied as they are. With a seed the segment is sealed;
// without one it is written unsealed.
func Append(earlier []byte, d Draft) ([]byte, error) {
	entries := []Entry{{Name: "mimetype", Data: []byte(MediaType(d.Format.ID))}}
	created := d.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")
	var previous *Previous
	sequence := 1
	if earlier != nil {
		file, err := Open(earlier)
		if err != nil {
			return nil, err
		}
		if file.Format != d.Format.ID {
			return nil, refuse("this is a .%s file, not a .%s file", file.Format, d.Format.ID)
		}
		for _, s := range file.Segments {
			for _, f := range s.Files {
				entries = append(entries, Entry{Name: s.Dir() + "/" + f.Name, Data: f.Data})
			}
		}
		last := file.Segments[len(file.Segments)-1]
		raw, header, problems := ReadHeader(last)
		if header == nil || len(problems) > 0 {
			return nil, refuse("the last segment cannot be followed: %s", problems[0])
		}
		sequence = last.Sequence + 1
		// what this issuer saw of the seals it builds on, on the day it builds on them
		state, problem, checks := SealingOf(last, raw)
		if state == Invalid {
			if problem == "" {
				problem = "its seals are not valid"
			}
			return nil, refuse("the last segment cannot be followed: %s", problem)
		}
		previous = &Previous{Sequence: last.Sequence, Digest: Digest(raw, "sha-256"), Sealing: state, CheckedAt: created, Seals: []PreviousSeal{}}
		// each key is judged at the time of its seal: the one a directory witnessed, when this issuer believes that directory
		_, sealEntries, _ := readSeals(last)
		for i, check := range checks {
			when := SealTime{Status: "declared", At: header.CreatedAt}
			if i < len(sealEntries) {
				when, _ = TimeOf(sealEntries[i], header.CreatedAt, d.Trust.Directories)
			}
			seen := PreviousSeal{Cryptographic: "valid", Trust: Resolve(check, header, d.Trust.Keys, when).Status}
			if check.KeyID != "" {
				kid := check.KeyID
				seen.KeyID = &kid
			}
			previous.Seals = append(previous.Seals, seen)
		}
	}
	id := d.ID
	if id == "" {
		var err error
		if id, err = randomUUID(); err != nil {
			return nil, err
		}
	}
	header := Header{AOS: Version, Format: d.Format, Sequence: sequence, ID: id, CreatedAt: created, Issuer: d.Issuer, Producer: d.Producer, Previous: previous, Parts: []PartEntry{}}
	seen := map[string]bool{}
	for _, p := range d.Parts {
		if !SafePath(p.Path) || !partPath.MatchString(p.Path) || seen[p.Path] {
			return nil, refuse("part path not allowed: %q", p.Path)
		}
		seen[p.Path] = true
		header.Parts = append(header.Parts, PartEntry{Path: p.Path, Type: p.Type, MediaType: p.MediaType, Size: int64(len(p.Data)), Digest: Digest(p.Data, "sha-256")})
	}
	// the bytes written are the bytes sealed, now or later: nobody re-serialises a header afterwards
	raw, err := pretty(header)
	if err != nil {
		return nil, err
	}
	dir := fmt.Sprintf("segments/%04d", sequence)
	entries = append(entries, Entry{Name: dir + "/segment.json", Data: raw})
	if d.Seed != nil {
		seals, err := sealsFile(raw, d.Seed)
		if err != nil {
			return nil, err
		}
		entries = append(entries, Entry{Name: dir + "/seals.json", Data: seals})
	}
	for _, part := range d.Parts {
		entries = append(entries, Entry{Name: dir + "/" + part.Path, Data: part.Data})
	}
	return WriteZip(entries)
}

// SealLast seals the last segment of a file, which was written unsealed.
// Nothing else changes: segment.json stays byte for byte what its issuer
// wrote, and the seals are set right after it. Only the last segment can be
// sealed this way: an earlier one already has a segment after it that says it
// bore no seal.
func SealLast(data, seed []byte) ([]byte, error) {
	file, err := Open(data)
	if err != nil {
		return nil, err
	}
	last := file.Segments[len(file.Segments)-1]
	raw, header, problems := ReadHeader(last)
	if header == nil || len(problems) > 0 {
		return nil, refuse("the last segment cannot be sealed: %s", problems[0])
	}
	if last.File("seals.json") != nil {
		return nil, refuse("the last segment already bears seals: only an unsealed segment is sealed afterwards")
	}
	// nobody seals what does not hold together: the seal would vouch for a header its own parts contradict
	listed := map[string]PartEntry{}
	for _, p := range header.Parts {
		listed[p.Path] = p
	}
	for _, f := range last.Files {
		if f.Name == "segment.json" {
			continue
		}
		p, ok := listed[f.Name]
		if !ok {
			return nil, refuse("the last segment cannot be sealed: %s is not in its header", f.Name)
		}
		if int64(len(f.Data)) != p.Size || Digest(f.Data, digestAlgorithm(p.Digest)) != p.Digest {
			return nil, refuse("the last segment cannot be sealed: %s is not what its header says", f.Name)
		}
	}
	seals, err := sealsFile(raw, seed)
	if err != nil {
		return nil, err
	}
	entries := []Entry{{Name: "mimetype", Data: []byte(file.MediaType)}}
	for _, s := range file.Segments {
		for _, f := range s.Files {
			entries = append(entries, Entry{Name: s.Dir() + "/" + f.Name, Data: f.Data})
			if s == last && f.Name == "segment.json" {
				entries = append(entries, Entry{Name: s.Dir() + "/seals.json", Data: seals})
			}
		}
	}
	return WriteZip(entries)
}

// pretty writes JSON as a person reads it, without escaping what HTML fears.
func pretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Finding is something a verification found. Level "error" makes the file
// invalid; "warning" is for what a person must know before relying on it.
type Finding struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Segment int    `json:"segment,omitempty"`
	// Path names the part a finding is about, when it is about one.
	Path string `json:"path,omitempty"`
}

// SealReport is one seal of a segment, judged.
type SealReport struct {
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
	Kind      string `json:"kind"`
	Role      string `json:"role"`
	Valid     bool   `json:"valid"`
	Why       string `json:"why,omitempty"`
	// Time: when the seal was made, proven by a directory or only declared.
	Time   *SealTime `json:"time,omitempty"`
	Origin *Origin   `json:"origin,omitempty"`
	// Fingerprint is the fingerprint of the seal: what a directory witnesses.
	Fingerprint string `json:"fingerprint,omitempty"`
	// JWK is the public key the seal carries.
	JWK *JWK `json:"jwk,omitempty"`
}

// PartReport is one part of a segment: intact, altered or withheld.
type PartReport struct {
	Path  string `json:"path"`
	Type  string `json:"type"`
	State string `json:"state"`
}

// SegmentReport is one segment, judged.
type SegmentReport struct {
	Sequence  int       `json:"sequence"`
	ID        string    `json:"id,omitempty"`
	CreatedAt string    `json:"createdAt,omitempty"`
	Issuer    *Party    `json:"issuer,omitempty"`
	Format    *Format   `json:"format,omitempty"`
	Producer  *Producer `json:"producer,omitempty"`
	// Sealing: sealed, unsealed, invalid or not-checked.
	Sealing string `json:"sealing"`
	// Covered: the segment is sealed, or a later sealed segment follows it.
	Covered bool         `json:"covered"`
	Seals   []SealReport `json:"seals"`
	Parts   []PartReport `json:"parts"`
	// Chain: first, linked, previous-missing or broken.
	Chain string `json:"chain,omitempty"`
}

// Report separates three questions:
//
//	integrity  was anything altered since each segment was sealed?
//	chain      do the segments follow each other, and is the beginning there?
//	origin     who sealed each segment, as far as the verifier's trust store knows?
type Report struct {
	Format string `json:"format,omitempty"`
	// Content: "checked" when the rules of the format were applied, "not-checked"
	// when this reader does not hold them and verified the container, the seals
	// and their times only (VerifyFile). Empty for a bare Verify.
	Content string `json:"content,omitempty"`
	// Valid: well formed, and nothing contradicts anything. An unsealed file can
	// be valid, and proves nothing.
	Valid bool `json:"valid"`
	// Sealed: how many segments bear a valid seal of their issuer: all, some, none.
	Sealed string `json:"sealed"`
	// Integrity: intact (every segment under a seal), unproven, broken.
	Integrity string          `json:"integrity"`
	Chain     string          `json:"chain"`  // complete, incomplete, broken
	Origin    string          `json:"origin"` // known, unknown, refused
	Segments  []SegmentReport `json:"segments"`
	Findings  []Finding       `json:"findings"`
}

var integrityCodes = map[string]bool{"container": true, "header": true, "format": true, "unlisted-file": true, "part-altered": true, "seals-malformed": true, "seal-invalid": true, "no-issuer-seal": true, "seal-removed": true, "witness-invalid": true}

// Verify verifies a file against a trust store: the keys the verifier knows,
// and the directories whose receipts it believes. For each seal it says its
// time: proven, when such a directory witnessed it, or only declared.
func Verify(data []byte, trust Trust) *Report {
	r := &Report{Segments: []SegmentReport{}, Findings: []Finding{}}
	note := func(level, code, message string, segment int, path string) {
		r.Findings = append(r.Findings, Finding{Level: level, Code: code, Message: message, Segment: segment, Path: path})
	}
	file, err := Open(data)
	if err != nil {
		note("error", "container", err.Error(), 0, "")
		r.Sealed, r.Integrity = "none", "broken"
		return r
	}
	r.Format = file.Format
	type seen struct {
		sequence  int
		raw       []byte
		createdAt string
		sealing   string
	}
	var before *seen
	for _, s := range file.Segments {
		raw, header, problems := ReadHeader(s)
		out := SegmentReport{Sequence: s.Sequence, Sealing: Unsealed, Seals: []SealReport{}, Parts: []PartReport{}}
		if s.File("seals.json") != nil {
			out.Sealing = Invalid
		}
		if header == nil || len(problems) > 0 {
			for _, p := range problems {
				note("error", "header", p, s.Sequence, "")
			}
			r.Segments = append(r.Segments, out)
			before = nil
			continue
		}
		issuer, format := header.Issuer, header.Format
		out.ID, out.CreatedAt, out.Issuer, out.Format, out.Producer = header.ID, header.CreatedAt, &issuer, &format, header.Producer
		if header.Format.ID != file.Format {
			note("error", "format", fmt.Sprintf("the segment is of format %q in a .%s file", header.Format.ID, file.Format), s.Sequence, "")
		}

		// the parts: every file of the segment is listed, every listed file is intact or withheld
		listed := map[string]bool{}
		for _, p := range header.Parts {
			listed[p.Path] = true
		}
		for _, f := range s.Files {
			if f.Name != "segment.json" && f.Name != "seals.json" && !listed[f.Name] {
				note("error", "unlisted-file", f.Name+" is in the segment but not in its header: nobody answers for it", s.Sequence, f.Name)
			}
		}
		for _, p := range header.Parts {
			state := "withheld"
			if data := s.File(p.Path); data != nil {
				state = "altered"
				if int64(len(data)) == p.Size && Digest(data, digestAlgorithm(p.Digest)) == p.Digest {
					state = "intact"
				}
			}
			out.Parts = append(out.Parts, PartReport{Path: p.Path, Type: p.Type, State: state})
			if state == "altered" {
				note("error", "part-altered", p.Path+" is not what its header says", s.Sequence, p.Path)
			}
		}

		// the seals: none is a state, said plainly; some that do not hold is an error
		present, entries, problem := readSeals(s)
		switch {
		case !present:
			note("warning", "unsealed", "this segment bears no seal: nothing proves who wrote it or that it was not changed", s.Sequence, "")
		case problem != "":
			note("error", "seals-malformed", problem, s.Sequence, "")
		default:
			issuerSealed, all := false, true
			for _, entry := range entries {
				check := CheckSeal(raw, entry)
				rep := SealReport{KeyID: check.KeyID, Algorithm: check.Algorithm, Kind: check.Kind, Role: check.Role, Valid: check.Valid, Why: check.Why, JWK: check.JWK, Fingerprint: SealFingerprint(entry)}
				if !check.Valid {
					all = false
					note("error", "seal-invalid", check.Why, s.Sequence, "")
					out.Seals = append(out.Seals, rep)
					continue
				}
				// when the seal was made: what a directory witnessed, or else what the segment declares
				when, found := TimeOf(entry, header.CreatedAt, trust.Directories)
				origin := Resolve(check, header, trust.Keys, when)
				rep.Time, rep.Origin = &when, &origin
				out.Seals = append(out.Seals, rep)
				for _, f := range found {
					note(f.Level, f.Code, f.Message, s.Sequence, "")
				}
				if check.Kind == "seal" && check.Role == "issuer" {
					issuerSealed = true
				}
				switch {
				case origin.Status == "unknown-key":
					note("warning", "origin-unknown", origin.Why, s.Sequence, "")
				case origin.Status != "trusted":
					note("error", "origin-"+origin.Status, origin.Why, s.Sequence, "")
				case origin.Why != "":
					note("warning", "origin-note", origin.Why, s.Sequence, "")
				}
			}
			if !issuerSealed {
				note("error", "no-issuer-seal", "no valid seal of the issuer", s.Sequence, "")
			}
			if issuerSealed && all {
				out.Sealing = Sealed
			}
		}

		// the chain
		switch {
		case header.Previous == nil:
			out.Chain = "first"
			if s.Sequence != 1 {
				note("error", "chain", "a segment that follows nothing must be the first", s.Sequence, "")
			}
		case before == nil:
			out.Chain = "previous-missing"
			note("warning", "chain-incomplete", fmt.Sprintf("the file does not hold segment %d, which this one follows: what came before is not shown", header.Previous.Sequence), s.Sequence, "")
		case header.Previous.Sequence != before.sequence || header.Previous.Digest != Digest(before.raw, digestAlgorithm(header.Previous.Digest)):
			out.Chain = "broken"
			note("error", "chain", fmt.Sprintf("this segment does not follow segment %d as it is in the file", before.sequence), s.Sequence, "")
		default:
			out.Chain = "linked"
			// what this segment says of the seals of the one before it, against what is there now
			said := header.Previous.Sealing
			if (said == Sealed || said == NotChecked) && before.sealing == Unsealed {
				note("error", "seal-removed", fmt.Sprintf("segment %d bore a seal when segment %d was added, and bears none now: its seal was removed", before.sequence, s.Sequence), before.sequence, "")
			} else if said == Unsealed && before.sealing != Unsealed {
				note("warning", "sealed-later", fmt.Sprintf("segment %d bore no seal when segment %d was added: it was sealed afterwards", before.sequence, s.Sequence), before.sequence, "")
			}
		}
		// a segment dated before the one it follows: possible only if a date is wrong, and worth a look
		if before != nil && parseTime(header.CreatedAt).Before(parseTime(before.createdAt)) {
			note("warning", "chain-dates", fmt.Sprintf("this segment is dated before segment %d, which it follows", before.sequence), s.Sequence, "")
		}
		before = &seen{sequence: s.Sequence, raw: raw, createdAt: header.CreatedAt, sealing: out.Sealing}
		r.Segments = append(r.Segments, out)
	}

	// a segment is under a seal when it is sealed, or when a later one that follows it is: that seal fixes it, without saying who wrote it
	for i := len(r.Segments) - 1; i >= 0; i-- {
		s := &r.Segments[i]
		s.Covered = s.Sealing == Sealed || (i+1 < len(r.Segments) && r.Segments[i+1].Chain == "linked" && r.Segments[i+1].Covered)
	}
	r.Valid, r.Integrity, r.Chain, r.Origin = true, "intact", "complete", "known"
	refused, count := false, 0
	for _, s := range r.Segments {
		if s.Sealing == Sealed {
			count++
		}
		if !s.Covered {
			r.Integrity = "unproven"
		}
	}
	switch {
	case count == len(r.Segments):
		r.Sealed = "all"
	case count > 0:
		r.Sealed = "some"
	default:
		r.Sealed = "none"
	}
	for _, f := range r.Findings {
		if f.Level == "error" {
			r.Valid = false
			if strings.HasPrefix(f.Code, "origin-") {
				refused = true
			}
		}
	}
	for _, f := range r.Findings {
		if f.Level == "error" && integrityCodes[f.Code] {
			r.Integrity = "broken"
		}
	}
	for _, f := range r.Findings {
		if f.Level == "error" && f.Code == "chain" {
			r.Chain = "broken"
		}
	}
	if r.Chain != "broken" {
		for _, f := range r.Findings {
			if f.Code == "chain-incomplete" {
				r.Chain = "incomplete"
			}
		}
	}
	for _, s := range r.Segments {
		trusted := false
		for _, x := range s.Seals {
			if x.Valid && x.Origin != nil && x.Origin.Status == "trusted" {
				trusted = true
			}
		}
		if !trusted {
			r.Origin = "unknown"
			if refused {
				r.Origin = "refused"
			}
			break
		}
	}
	return r
}

// Drop names a part to withhold.
type Drop struct {
	Sequence int
	Path     string
}

// Withhold gives a copy of a file without some of its parts. The seals stay
// valid, since they cover the digests of the parts and not the parts; the
// reader sees which were withheld. No key is needed.
func Withhold(data []byte, drop []Drop) ([]byte, error) {
	file, err := Open(data)
	if err != nil {
		return nil, err
	}
	entries := []Entry{{Name: "mimetype", Data: []byte(file.MediaType)}}
	for _, s := range file.Segments {
		for _, f := range s.Files {
			dropped := false
			for _, d := range drop {
				if d.Sequence == s.Sequence && d.Path == f.Name {
					dropped = true
				}
			}
			if dropped && (f.Name == "segment.json" || f.Name == "seals.json") {
				return nil, refuse("a header or its seals cannot be withheld")
			}
			if !dropped {
				entries = append(entries, Entry{Name: s.Dir() + "/" + f.Name, Data: f.Data})
			}
		}
	}
	return WriteZip(entries)
}
