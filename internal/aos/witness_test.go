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

// The time of a seal (AOS Seals, section 6; AOS Trust, 3.1 and 5.8), held to
// the examples of the standard.

const atlasFingerprint = "sha-256:f805d629d9ab45fa9fe39fabf3d7ad8a4c31c352580888bf9e87b0c0dd4900bf"

func firstSeal(t *testing.T, name string) SealEntry {
	t.Helper()
	_, seals, err := SealsOf(read(t, name), 0)
	if err != nil || len(seals) == 0 {
		t.Fatalf("%s: %v", name, err)
	}
	return seals[0].Entry
}

func decoded(t *testing.T, part string) string {
	t.Helper()
	raw, err := b64.DecodeString(part)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestTheFingerprintOfASealIsTheOneOfTheSpecification(t *testing.T) {
	if got := SealFingerprint(firstSeal(t, "amine-benali-2026.hr")); got != atlasFingerprint {
		t.Fatalf("fingerprint %s", got)
	}
	// the receipt changes nothing in the two strings of the seal: the witnessed file has the same fingerprint
	if got := SealFingerprint(firstSeal(t, "amine-benali-2026-witnessed.hr")); got != atlasFingerprint {
		t.Fatalf("the witnessed file: fingerprint %s", got)
	}
}

func TestARequestIsWhatTheSpecificationWrites(t *testing.T) {
	request, err := WitnessRequest(firstSeal(t, "amine-benali-2026.hr"), testSeed(t, "atlas-conseil"), "https://Directory.Example")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(request, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %s", request)
	}
	if got, want := decoded(t, parts[0]), `{"alg":"EdDSA","typ":"aos-witness-request+jws","kid":"4qe6Wy0zTEqxNYqpYDzp98xeRibXYfR_NvdCpnbyVHI"}`; got != want {
		t.Fatalf("header %s", got)
	}
	if got, want := decoded(t, parts[1]), `{"fingerprint":"`+atlasFingerprint+`","directory":"directory.example"}`; got != want {
		t.Fatalf("payload %s", got)
	}
	// a directory reads it, and finds the signature of the key it names
	ask := ReadWitnessRequest(request, "directory.example")
	atlas, _ := PublicOfSeed(testSeed(t, "atlas-conseil"))
	numidia, _ := PublicOfSeed(testSeed(t, "numidia-tech"))
	if ask.Code != "" || ask.Fingerprint != atlasFingerprint || !ask.Holds(atlas) || ask.Holds(numidia) {
		t.Fatalf("the request as a directory reads it: %+v", ask)
	}
	if other := ReadWitnessRequest(request, "another.example"); other.Code != "wrong_directory" {
		t.Fatalf("a request for another directory: %+v", other)
	}
	// only the key that sealed asks
	if _, err := WitnessRequest(firstSeal(t, "amine-benali-2026.hr"), testSeed(t, "numidia-tech"), "directory.example"); err == nil {
		t.Fatal("a key that did not seal asked for the seal to be witnessed")
	}
}

// When each seal of the examples was made is in the vectors of the standard
// (standard_vectors_test.go). What the vectors do not hold is kept here: every
// seal has a time, and a proven one names the directory that witnessed it and
// its place in that directory's log.
func TestTheTimeOfEachSealOfTheExamples(t *testing.T) {
	trust := exampleTrust(t)
	entry := map[string]int64{
		"amine-benali-2026-witnessed.hr":             2,
		"amine-benali-2031-revoked-key-witnessed.hr": 4,
	}
	names, _ := filepath.Glob(filepath.Join("testdata", "*.hr"))
	proven := 0
	for _, path := range names {
		name := filepath.Base(path)
		r := VerifyHR(read(t, name), trust)
		for _, s := range r.Segments {
			for _, seal := range s.Seals {
				if seal.Time == nil {
					t.Fatalf("%s: a seal without a time", name)
				}
				if seal.Time.Status != "proven" {
					continue
				}
				proven++
				if seal.Time.By == nil || seal.Time.By.Name != "AOS test directory" || seal.Time.Log == nil || seal.Time.Log.Seq < 1 {
					t.Errorf("%s: a proven time that does not name its directory and its place in the log: %+v", name, seal.Time)
				}
				if want, known := entry[name]; known && seal.Time.Log != nil && seal.Time.Log.Seq != want {
					t.Errorf("%s: entry %d of the log, want %d", name, seal.Time.Log.Seq, want)
				}
			}
		}
	}
	if proven < len(entry) {
		t.Fatalf("%d proven times among the examples, at least %d expected", proven, len(entry))
	}
}

// With the keys of the trust store and without its directories no receipt is
// counted: the witnessed files say so, and the seal of the revoked key is
// refused like the one without a receipt.
func TestWithoutTheDirectoryNoReceiptIsCounted(t *testing.T) {
	trust := Trust{Keys: exampleTrust(t).Keys}
	r := VerifyHR(read(t, "amine-benali-2026-witnessed.hr"), trust)
	if !r.Valid || codes(r, "warning") != "witness-unknown" || r.Segments[0].Seals[0].Time.Status != "declared" {
		t.Fatalf("witnessed, directory unknown: %+v", r)
	}
	r = VerifyHR(read(t, "amine-benali-2031-revoked-key-witnessed.hr"), trust)
	if r.Valid || r.Origin != "refused" || codes(r, "error") != "origin-revoked" || codes(r, "warning") != "witness-unknown" {
		t.Fatalf("revoked key, directory unknown: valid %v, origin %s, %s / %s", r.Valid, r.Origin, codes(r, "error"), codes(r, "warning"))
	}
}

// A revoked key, row by row of AOS Trust, 3.1.
func TestARevokedKeyIsBelievedOnlyWithAReceiptBefore(t *testing.T) {
	trust := exampleTrust(t)
	seal := firstSeal(t, "amine-benali-2031-revoked-key.hr")
	file, _ := Open(read(t, "amine-benali-2031-revoked-key.hr"))
	raw, header, _ := ReadHeader(file.Segments[0])
	check := CheckSeal(raw, seal)
	if !check.Valid {
		t.Fatal(check.Why)
	}
	at := func(when SealTime) string { return Resolve(check, header, trust.Keys, when).Status }
	if got := at(SealTime{Status: "declared", At: "2031-06-30T10:00:00Z"}); got != "revoked" {
		t.Errorf("declared, long before the revocation: %s", got)
	}
	if got := at(SealTime{Status: "proven", At: "2032-03-01T00:00:00Z"}); got != "revoked" {
		t.Errorf("proven, at the revocation: %s", got)
	}
	if got := at(SealTime{Status: "proven", At: "2032-02-29T23:59:59Z"}); got != "trusted" {
		t.Errorf("proven, a second before the revocation: %s", got)
	}
	if got := at(SealTime{Status: "proven", At: "2030-01-31T00:00:00Z"}); got != "outside-validity" {
		t.Errorf("proven, before the key was valid: %s", got)
	}
}

func TestTheReceiptsOfTheExamplesAreInTheLogOfTheTestDirectory(t *testing.T) {
	var log struct {
		Entries []LogEntry `json:"entries"`
	}
	if err := json.Unmarshal(read(t, "test-directory-log.json"), &log); err != nil {
		t.Fatal(err)
	}
	var previous *string
	for _, e := range log.Entries {
		if e.HashOf() != e.Hash {
			t.Fatalf("entry %d: the hash computed here is not the one it bears", e.Seq)
		}
		if (previous == nil) != (e.Previous == nil) || (previous != nil && *previous != *e.Previous) {
			t.Fatalf("entry %d does not follow the one before", e.Seq)
		}
		hash := e.Hash
		previous = &hash
	}
	trust := exampleTrust(t)
	for _, name := range []string{"amine-benali-2026-witnessed.hr", "amine-benali-2031-revoked-key-witnessed.hr"} {
		seal := firstSeal(t, name)
		receipts, _, problem := evidences(seal)
		if problem != "" || len(receipts) != 1 {
			t.Fatalf("%s: %d receipts, %s", name, len(receipts), problem)
		}
		var receipt string
		_ = json.Unmarshal(receipts[0], &receipt)
		found := CheckReceipt(receipt, seal, trust.Directories)
		if found.Status != "proven" {
			t.Fatalf("%s: %+v", name, found)
		}
		if why := CheckReceiptAgainstLog(found, SealFingerprint(seal), log.Entries); why != "" {
			t.Fatalf("%s: %s", name, why)
		}
	}
}

// A receipt made here for the seal of 2026, with what the test directory wrote
// in its log, and put beside the seal here, gives the witnessed example: the
// same entries, each to the byte.
func TestAReceiptPutBesideASealGivesTheWitnessedExample(t *testing.T) {
	trust := exampleTrust(t)
	plainFile := read(t, "amine-benali-2026.hr")
	receipt, err := MakeReceipt(ReceiptClaim{
		Fingerprint: atlasFingerprint, KID: "4qe6Wy0zTEqxNYqpYDzp98xeRibXYfR_NvdCpnbyVHI", WitnessedAt: "2026-06-30T15:00:07Z", Directory: "directory.example",
		Log: LogPlace{Seq: 2, Hash: "sha-256:5cafa78be2119628c7984e9c93140603080613d1bbea6e47587a07d82f0a9de7"},
	}, testSeed(t, "aos-test-directory"))
	if err != nil {
		t.Fatal(err)
	}
	witnessed, err := AttachReceipt(plainFile, 0, 0, receipt, trust.Directories)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := ReadZip(witnessed, DefaultLimits)
	want, _ := ReadZip(read(t, "amine-benali-2026-witnessed.hr"), DefaultLimits)
	if len(got) != len(want) {
		t.Fatalf("%d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Name != want[i].Name || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Fatalf("entry %d: %s differs from %s of the published example\n%s", i, got[i].Name, want[i].Name, got[i].Data)
		}
	}
	// nothing but seals.json changed, and in it neither string of the seal
	before, _ := ReadZip(plainFile, DefaultLimits)
	for i := range before {
		if before[i].Name != got[i].Name || (!strings.HasSuffix(before[i].Name, "seals.json") && !bytes.Equal(before[i].Data, got[i].Data)) {
			t.Fatalf("%s changed", before[i].Name)
		}
	}
	if a, b := firstSeal(t, "amine-benali-2026.hr"), firstSeal(t, "amine-benali-2026-witnessed.hr"); a.Protected != b.Protected || a.Signature != b.Signature {
		t.Fatal("the seal changed")
	}
}

func TestAReceiptThatIsNotOfTheSealIsNotKept(t *testing.T) {
	trust := exampleTrust(t)
	directory := testSeed(t, "aos-test-directory")
	claim := ReceiptClaim{Fingerprint: atlasFingerprint, KID: "4qe6Wy0zTEqxNYqpYDzp98xeRibXYfR_NvdCpnbyVHI", WitnessedAt: "2026-06-30T15:00:07Z", Directory: "directory.example", Log: LogPlace{Seq: 2, Hash: atlasFingerprint}}
	seal := firstSeal(t, "amine-benali-2026.hr")
	receipt := func(change func(c *ReceiptClaim), seed []byte) string {
		c := claim
		change(&c)
		out, err := MakeReceipt(c, seed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	good := receipt(func(*ReceiptClaim) {}, directory)
	if found := CheckReceipt(good, seal, trust.Directories); found.Status != "proven" || found.At != claim.WitnessedAt {
		t.Fatalf("a good receipt: %+v", found)
	}
	cases := map[string]string{
		"another fingerprint":   receipt(func(c *ReceiptClaim) { c.Fingerprint = "sha-256:" + strings.Repeat("0", 64) }, directory),
		"another sealing key":   receipt(func(c *ReceiptClaim) { c.KID = "NAZRWh3mvzqjvDMiuvTDBkspuBLzjAtSzsS9av1peVY" }, directory),
		"a time with fractions": receipt(func(c *ReceiptClaim) { c.WitnessedAt = "2026-06-30T15:00:07.5Z" }, directory),
		"not a JWS":             "not.a-receipt",
		"a tampered payload":    strings.Replace(good, ".", ".e30", 1),
	}
	for what, r := range cases {
		if found := CheckReceipt(r, seal, trust.Directories); found.Status != "invalid" {
			t.Errorf("%s: %+v", what, found)
		}
		if _, err := AttachReceipt(read(t, "amine-benali-2026.hr"), 0, 0, r, trust.Directories); err == nil {
			t.Errorf("%s: the receipt was kept", what)
		}
	}
	// a seal presented as a receipt, a request presented as a receipt: the types keep them apart
	request, _ := WitnessRequest(seal, testSeed(t, "atlas-conseil"), "directory.example")
	if found := CheckReceipt(request, seal, trust.Directories); found.Status != "invalid" {
		t.Errorf("a request taken for a receipt: %+v", found)
	}
	// sealed by a directory the verifier does not know: not counted, and no error
	unknown := receipt(func(*ReceiptClaim) {}, testSeed(t, "unknown-directory"))
	if found := CheckReceipt(unknown, seal, trust.Directories); found.Status != "unknown-directory" {
		t.Errorf("an unknown directory: %+v", found)
	}
	// the key of a known directory named, and another key signing: the seal of the directory does not hold
	forged := strings.Join(append(strings.Split(good, ".")[:2], strings.Split(unknown, ".")[2]), ".")
	if found := CheckReceipt(forged, seal, trust.Directories); found.Status != "invalid" {
		t.Errorf("a forged receipt: %+v", found)
	}
}

func TestADeclaredDateLaterThanTheProvenOneIsPointedOut(t *testing.T) {
	trust := exampleTrust(t)
	seal := firstSeal(t, "amine-benali-2026-witnessed.hr")
	// the segment says 15:00:00, the directory saw the seal at 15:00:07
	when, found := TimeOf(seal, "2026-06-30T15:05:07Z", trust.Directories)
	if when.Status != "proven" || len(found) != 0 {
		t.Fatalf("300 seconds after: %+v %+v", when, found)
	}
	if _, found := TimeOf(seal, "2026-06-30T15:05:08Z", trust.Directories); len(found) != 1 || found[0].Code != "declared-after-proven" || found[0].Level != "warning" {
		t.Fatalf("301 seconds after: %+v", found)
	}
	// evidence of a type this reader does not know stays where it is, and is said
	other := seal
	other.Header = json.RawMessage(`{"aosEvidence":[{"type":"rfc3161","token":"AAAA"}]}`)
	if when, found := TimeOf(other, "2026-06-30T15:00:00Z", trust.Directories); when.Status != "declared" || len(found) != 1 || found[0].Code != "evidence-unknown" {
		t.Fatalf("unknown evidence: %+v %+v", when, found)
	}
	for _, header := range []string{`[]`, `{"aosEvidence":{}}`, `{"aosEvidence":[{"receipt":"x"}]}`} {
		other.Header = json.RawMessage(header)
		if _, found := TimeOf(other, "2026-06-30T15:00:00Z", trust.Directories); len(found) != 1 || found[0].Code != "witness-invalid" || found[0].Level != "error" {
			t.Errorf("header %s: %+v", header, found)
		}
	}
}

// The reference must read a request made here as a directory would, and must
// accept a file whose seal was witnessed through this package. It needs node
// and the repository of the standard beside this one; skipped otherwise.
func TestTheReferenceAcceptsWhatIsWitnessedHere(t *testing.T) {
	root := os.Getenv("AOS_STANDARD")
	if root == "" {
		root = filepath.Join("..", "..", "..", "algeria-open-standard")
	}
	cli := filepath.Join(root, "impl", "js", "src", "cli.mjs")
	if _, err := os.Stat(cli); err != nil {
		t.Skip("the reference implementation is not beside this repository")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	// a file sealed here, its seal witnessed by a stand-in for the test directory, the receipt put beside it here
	sealed, err := SealLast(read(t, "amine-benali-2026-unsealed.hr"), testSeed(t, "atlas-conseil"))
	if err != nil {
		t.Fatal(err)
	}
	_, seals, err := SealsOf(sealed, 0)
	if err != nil {
		t.Fatal(err)
	}
	request, err := WitnessRequest(seals[0].Entry, testSeed(t, "atlas-conseil"), "directory.example")
	if err != nil {
		t.Fatal(err)
	}
	ask := ReadWitnessRequest(request, "directory.example")
	entry := LogEntry{Seq: 7, At: "2026-06-30T15:00:09Z", Kind: "seal-witnessed", Detail: json.RawMessage(`{"fingerprint":"` + ask.Fingerprint + `"}`)}
	receipt, err := MakeReceipt(ReceiptClaim{Fingerprint: ask.Fingerprint, KID: ask.KID, WitnessedAt: entry.At, Directory: "directory.example", Log: LogPlace{Seq: entry.Seq, Hash: entry.HashOf()}}, testSeed(t, "aos-test-directory"))
	if err != nil {
		t.Fatal(err)
	}
	witnessed, err := AttachReceipt(sealed, 0, 0, receipt, exampleTrust(t).Directories)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "witnessed.hr")
	if err := os.WriteFile(file, witnessed, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", cli, "verify", file, "--trust", filepath.Join("testdata", "trust.json")).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "time proven by AOS test directory at 2026-06-30T15:00:09Z (entry 7 of its log)") {
		t.Fatalf("the reference did not read the time as proven: %v\n%s", err, out)
	}
	// the request, read by the reference as a directory reads it
	witness, _ := filepath.Abs(filepath.Join(root, "impl", "js", "src", "witness.mjs"))
	script := `import { readWitnessRequest } from ` + "'file:///" + filepath.ToSlash(witness) + "'" + `
import { readFileSync } from 'node:fs'
const key = JSON.parse(readFileSync(process.argv[3], 'utf8'))
const ask = readWitnessRequest(process.argv[2], 'directory.example')
const { d, warning, ...pub } = key
console.log(JSON.stringify({ code: ask.code ?? null, fingerprint: ask.fingerprint ?? null, holds: ask.holds ? ask.holds(pub) : false }))`
	program := filepath.Join(t.TempDir(), "read-request.mjs")
	if err := os.WriteFile(program, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	read, err := exec.Command("node", program, request, filepath.Join("testdata", "keys", "atlas-conseil.test-key.json")).CombinedOutput()
	if err != nil || !strings.Contains(string(read), `"code":null`) || !strings.Contains(string(read), `"holds":true`) || !strings.Contains(string(read), atlasFingerprint) {
		t.Fatalf("the reference did not accept the request: %v\n%s", err, read)
	}
}
