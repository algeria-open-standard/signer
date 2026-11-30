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

// What the tests of this package share: the published examples of the
// standard, copied into testdata by scripts/vectors.sh. The verdicts they must
// reach are in standard_vectors_test.go, read from the standard's vectors.json.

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

// Sealed afterwards with the same key, the unsealed example holds what the
// sealed example holds: the same entries in the same order, each to the byte,
// the seal included (an Ed25519 signature is the same whoever computes it).
// The archives themselves may differ: two compressors do not write the same
// bytes for the same content.
func TestSealingLaterGivesTheContentOfTheSealedExample(t *testing.T) {
	sealed, err := SealLast(read(t, "nadir-oukaci-2026-unsealed.hr"), testSeed(t, "atlas-conseil"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadZip(sealed, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ReadZip(read(t, "nadir-oukaci-2026.hr"), DefaultLimits)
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
	if _, err := SealLast(read(t, "nadir-oukaci-2026.hr"), seed); err == nil || !strings.Contains(err.Error(), "already bears seals") {
		t.Fatalf("a sealed segment was sealed again: %v", err)
	}
	// the mixed file: its unsealed segment is the second of three, and stays as it is
	if _, err := SealLast(read(t, "nadir-oukaci-2030-mixed.hr"), seed); err == nil {
		t.Fatal("a file whose last segment is sealed was sealed again")
	}
}

func TestSealingLeavesTheHeaderAsItWas(t *testing.T) {
	before, _ := Open(read(t, "nadir-oukaci-2026-unsealed.hr"))
	seed, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealLast(read(t, "nadir-oukaci-2026-unsealed.hr"), seed)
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
	sealed, err := SealLast(read(t, "nadir-oukaci-2026-unsealed.hr"), testSeed(t, "atlas-conseil"))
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
