package aos

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The published examples of the standard are its test vectors: this package
// must reach the verdicts of formats/hr/README.md on every one of them. They
// are copied into testdata by scripts/vectors.sh.

func read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func exampleTrust(t *testing.T) Trust {
	t.Helper()
	var store Trust
	if err := json.Unmarshal(read(t, "trust.json"), &store); err != nil {
		t.Fatal(err)
	}
	if len(store.Keys) != 4 || len(store.Directories) != 1 {
		t.Fatalf("the trust store of the examples: %d keys, %d directories", len(store.Keys), len(store.Directories))
	}
	return store
}

func testSeed(t *testing.T, name string) []byte {
	t.Helper()
	var key struct {
		D string `json:"d"`
	}
	if err := json.Unmarshal(read(t, "keys/"+name+".test-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	seed, err := b64.DecodeString(key.D)
	if err != nil || len(seed) != 32 {
		t.Fatalf("test key %s: %v", name, err)
	}
	return seed
}

func codes(r *Report, level string) string {
	out := []string{}
	for _, f := range r.Findings {
		if f.Level == level {
			out = append(out, f.Code)
		}
	}
	return strings.Join(out, ",")
}

func TestTheVectorsOfTheStandard(t *testing.T) {
	trust := exampleTrust(t)
	cases := []struct {
		file                                     string
		valid                                    bool
		sealed, integrity, chain, origin, states string
		errors, warnings                         string
	}{
		{"amine-benali-2026.hr", true, "all", "intact", "complete", "known", "sealed", "", ""},
		{"amine-benali-2028.hr", true, "all", "intact", "complete", "known", "sealed,sealed", "", ""},
		{"amine-benali-2028-without-payroll.hr", true, "all", "intact", "complete", "known", "sealed,sealed", "", ""},
		{"amine-benali-2030.hr", true, "all", "intact", "complete", "known", "sealed,sealed,sealed", "", ""},
		{"amine-benali-2026-unsealed.hr", true, "none", "unproven", "complete", "unknown", "unsealed", "", "unsealed"},
		{"amine-benali-2030-mixed.hr", true, "some", "intact", "complete", "unknown", "sealed,unsealed,sealed", "", "unsealed"},
		{"amine-benali-2030-sealed-late.hr", true, "all", "intact", "complete", "known", "sealed,sealed,sealed", "", "sealed-later"},
		{"amine-benali-2030-seal-removed.hr", false, "some", "broken", "complete", "unknown", "sealed,unsealed,sealed", "seal-removed", "unsealed"},
		// the time of a seal (seals and trust 0.3)
		{"amine-benali-2026-witnessed.hr", true, "all", "intact", "complete", "known", "sealed", "", ""},
		{"amine-benali-2031-revoked-key-witnessed.hr", true, "all", "intact", "complete", "known", "sealed", "", "origin-note"},
		{"amine-benali-2031-revoked-key.hr", false, "all", "intact", "complete", "refused", "sealed", "origin-revoked", ""},
		{"amine-benali-2026-witness-of-another-seal.hr", false, "all", "broken", "complete", "known", "sealed", "witness-invalid", ""},
		{"amine-benali-2026-witness-unknown-directory.hr", true, "all", "intact", "complete", "known", "sealed", "", "witness-unknown"},
	}
	for _, c := range cases {
		r := VerifyHR(read(t, c.file), trust)
		states := []string{}
		for _, s := range r.Segments {
			states = append(states, s.Sealing)
		}
		got := []any{r.Valid, r.Sealed, r.Integrity, r.Chain, r.Origin, strings.Join(states, ","), codes(r, "error"), codes(r, "warning")}
		want := []any{c.valid, c.sealed, c.integrity, c.chain, c.origin, c.states, c.errors, c.warnings}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s: got %v, want %v", c.file, got, want)
				break
			}
		}
	}
}

// Sealed afterwards with the same key, the unsealed example holds what the
// sealed example holds: the same entries in the same order, each to the byte,
// the seal included (an Ed25519 signature is the same whoever computes it).
// The archives themselves may differ: two compressors do not write the same
// bytes for the same content.
func TestSealingLaterGivesTheContentOfTheSealedExample(t *testing.T) {
	sealed, err := SealLast(read(t, "amine-benali-2026-unsealed.hr"), testSeed(t, "atlas-conseil"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadZip(sealed, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ReadZip(read(t, "amine-benali-2026.hr"), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Fatalf("entry %d: %s differs from %s of the published example", i, got[i].Name, want[i].Name)
		}
	}
}

func TestOnlyAnUnsealedLastSegmentIsSealedLater(t *testing.T) {
	seed := testSeed(t, "atlas-conseil")
	if _, err := SealLast(read(t, "amine-benali-2026.hr"), seed); err == nil || !strings.Contains(err.Error(), "already bears seals") {
		t.Fatalf("a sealed segment was sealed again: %v", err)
	}
	// the mixed file: its unsealed segment is the second of three, and stays as it is
	if _, err := SealLast(read(t, "amine-benali-2030-mixed.hr"), seed); err == nil {
		t.Fatal("a file whose last segment is sealed was sealed again")
	}
}

func TestSealingLeavesTheHeaderAsItWas(t *testing.T) {
	before, _ := Open(read(t, "amine-benali-2026-unsealed.hr"))
	seed, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealLast(read(t, "amine-benali-2026-unsealed.hr"), seed)
	if err != nil {
		t.Fatal(err)
	}
	after, err := Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before.Segments[0].File("segment.json"), after.Segments[0].File("segment.json")) {
		t.Fatal("segment.json changed")
	}
	if after.Segments[0].Files[1].Name != "seals.json" {
		t.Fatalf("seals.json is not right after the header: %s", after.Segments[0].Files[1].Name)
	}
	r := Verify(sealed, Trust{})
	if !r.Valid || r.Sealed != "all" || r.Integrity != "intact" || r.Origin != "unknown" {
		t.Fatalf("unexpected verdict: %+v", r)
	}
}

func TestAnUnsealedSegmentIsWrittenAndFollowed(t *testing.T) {
	issuer := Party{Name: "SARL Gamma", Country: "DZ", Identifiers: []Identifier{{Scheme: "dz:nif", Value: "000016000000009"}}}
	part := []Part{{Path: "parts/note.json", Type: "x.note", MediaType: "application/json", Data: []byte("{}\n")}}
	at := parseTime("2027-01-05T09:00:00Z")
	first, err := Append(nil, Draft{Format: HR, Issuer: issuer, Parts: part, CreatedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	if r := Verify(first, Trust{}); !r.Valid || r.Sealed != "none" || r.Integrity != "unproven" {
		t.Fatalf("an unsealed file: %+v", r)
	}
	seed, _, _ := GenerateKey()
	second, err := Append(first, Draft{Format: HR, Issuer: issuer, Parts: part, CreatedAt: at.AddDate(1, 0, 0), Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := Open(second)
	_, header, problems := ReadHeader(file.Segments[1])
	if len(problems) > 0 || header.Previous.Sealing != Unsealed {
		t.Fatalf("the second segment does not say the first was unsealed: %v %+v", problems, header.Previous)
	}
	// the later seal fixes the first segment without saying who wrote it
	if r := Verify(second, Trust{}); !r.Valid || r.Sealed != "some" || r.Integrity != "intact" || !r.Segments[0].Covered {
		t.Fatalf("a mixed file: %+v", r)
	}
}

// The reference tool must accept what this package seals. It needs node and
// the repository of the standard beside this one; skipped otherwise.
func TestTheReferenceAcceptsAFileSealedHere(t *testing.T) {
	cli := os.Getenv("AOS_REFERENCE")
	if cli == "" {
		cli = filepath.Join("..", "..", "..", "algeria-open-standard", "impl", "js", "src", "cli.mjs")
	}
	if _, err := os.Stat(cli); err != nil {
		t.Skip("the reference implementation is not beside this repository")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	sealed, err := SealLast(read(t, "amine-benali-2026-unsealed.hr"), testSeed(t, "atlas-conseil"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "sealed.hr")
	if err := os.WriteFile(file, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", cli, "verify", file, "--trust", filepath.Join("testdata", "trust.json")).CombinedOutput()
	if err != nil {
		t.Fatalf("the reference refused the file: %v\n%s", err, out)
	}
}
