package core

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/keystore"
)

func vector(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "aos", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var atlas = aos.Party{Name: "SARL Atlas Conseil", Country: "DZ", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000016000000001"}}}

func start(t *testing.T) (*App, keystore.Key) {
	t.Helper()
	app, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Create("a passphrase long enough"); err != nil {
		t.Fatal(err)
	}
	key, err := app.Store.Import(vector(t, "keys/atlas-conseil.test-key.json"), "Atlas", atlas)
	if err != nil {
		t.Fatal(err)
	}
	return app, key
}

func TestAFileIsShownThenSealedThenReadAgain(t *testing.T) {
	app, key := start(t)
	in, err := app.Open("amine-benali-2026-unsealed.hr", vector(t, "amine-benali-2026-unsealed.hr"))
	if err != nil {
		t.Fatal(err)
	}
	if !in.CanSeal || in.Person != "Amine Benali" || in.Issuer.Name != "SARL Atlas Conseil" || in.Report.Sealed != "none" || in.Directory != "none" {
		t.Fatalf("the unsealed example: %+v", in)
	}
	if len(in.Keys) != 1 || in.Keys[0].Fit != "same" {
		t.Fatalf("the key of the issuer was not recognised: %+v", in.Keys)
	}
	sealed, err := app.Seal(in.ID, key.KID, "")
	if err != nil {
		t.Fatal(err)
	}
	// its own key is known to this computer: the origin is known, at the level of a key held directly
	if sealed.Name != "amine-benali-2026.hr" || !sealed.Sealed || sealed.CanSeal || sealed.WhyNot != "sealed" || sealed.Report.Sealed != "all" || sealed.Report.Integrity != "intact" || sealed.Report.Origin != "known" {
		t.Fatalf("the sealed file: %+v %+v", sealed, sealed.Report)
	}
	if _, err := app.Seal(sealed.ID, key.KID, ""); !errors.Is(err, ErrCannotSeal) {
		t.Fatalf("a sealed file was sealed again: %v", err)
	}
	journal := app.Journal()
	if len(journal) != 1 || journal[0].Digest != sealed.Digest || journal[0].Issuer != "SARL Atlas Conseil" || journal[0].KeyName != "Atlas" || journal[0].Requester != "" {
		t.Fatalf("journal: %+v", journal)
	}
	// the journal is kept across starts
	again, _ := New(app.dir)
	if len(again.Journal()) != 1 {
		t.Fatal("the journal was not written")
	}
}

func TestAKeyOfAnotherCompanyIsSaidToBe(t *testing.T) {
	app, _ := start(t)
	other, _ := app.Store.Generate("Numidia", aos.Party{Name: "EURL Numidia Tech", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000031000000002"}}})
	bare, _ := app.Store.Generate("No identifier", aos.Party{Name: "?"})
	in, _ := app.Open("x.hr", vector(t, "amine-benali-2026-unsealed.hr"))
	fits := map[string]string{}
	for _, k := range in.Keys {
		fits[k.KID] = k.Fit
	}
	if fits[other.KID] != "other" || fits[bare.KID] != "unknown" {
		t.Fatalf("fits: %+v", fits)
	}
	// it sets no seal: a reader who knows the key would refuse it
	if _, err := app.Seal(in.ID, other.KID, ""); !errors.Is(err, ErrOtherHolder) {
		t.Fatalf("the key of another company sealed: %v", err)
	}
	if len(app.Journal()) != 0 {
		t.Fatal("a refused seal was journalled")
	}
	// one number in common does not make up for another that differs: the rule is the reader's
	atlas := aos.Party{Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000016000000001"}, {Scheme: "dz:rc", Value: "16/00-0000001B23"}}}
	for want, holder := range map[string]aos.Party{
		"same":    {Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "0000 1600 0000 001"}}},
		"other":   {Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000016000000001"}, {Scheme: "dz:rc", Value: "31/00-0000002B26"}}},
		"unknown": {},
	} {
		if got := fit(holder, atlas); got != want {
			t.Fatalf("fit of %+v: %s, wanted %s", holder, got, want)
		}
	}
	// a key without a number may seal: the reader is told nothing of its holder
	if _, err := app.Seal(in.ID, bare.KID, ""); err != nil {
		t.Fatal(err)
	}
}

func TestARequestIsNotWithdrawnWhileItsAnswerIsCarriedOut(t *testing.T) {
	app, _ := start(t)
	r, err := app.AskAccess("https://app.example")
	if err != nil {
		t.Fatal(err)
	}
	inside, release, settled := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		settled <- app.settle(r.ID, func(*Request) (string, error) {
			close(inside)
			<-release
			return "approved", nil
		})
	}()
	<-inside
	type answer struct {
		status    string
		withdrawn bool
	}
	got := make(chan answer, 1)
	go func() {
		status, withdrawn, _ := app.Withdraw(r.ID)
		got <- answer{status, withdrawn}
	}()
	select {
	case a := <-got:
		t.Fatalf("withdrawn while the answer was being carried out: %+v", a)
	case <-time.After(150 * time.Millisecond):
	}
	// nor is it answered twice meanwhile
	if err := app.Deny(r.ID); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("a second answer was taken: %v", err)
	}
	close(release)
	if err := <-settled; err != nil {
		t.Fatal(err)
	}
	if a := <-got; a.status != "approved" || a.withdrawn {
		t.Fatalf("after the answer: %+v", a)
	}
	// and a request that waits is withdrawn at once
	r, _ = app.AskAccess("https://other.example")
	if status, withdrawn, err := app.Withdraw(r.ID); err != nil || status != "withdrawn" || !withdrawn || len(app.Requests()) != 0 {
		t.Fatalf("withdrawal: %s %v %v", status, withdrawn, err)
	}
	if _, _, err := app.Withdraw("unknown"); !errors.Is(err, ErrNoRequest) {
		t.Fatalf("an unknown request: %v", err)
	}
}

func TestWhatCannotBeSealedIsSaid(t *testing.T) {
	app, key := start(t)
	for name, why := range map[string]string{"amine-benali-2026.hr": "sealed", "amine-benali-2030-seal-removed.hr": "invalid", "amine-benali-2030-mixed.hr": "sealed"} {
		in, err := app.Open(name, vector(t, name))
		if err != nil || in.CanSeal || in.WhyNot != why {
			t.Fatalf("%s: %v %+v", name, err, in)
		}
		if _, err := app.Seal(in.ID, key.KID, ""); !errors.Is(err, ErrCannotSeal) {
			t.Fatalf("%s was sealed: %v", name, err)
		}
	}
	in, _ := app.Open("notes.txt", []byte("not a file of the standard"))
	if in.CanSeal || in.WhyNot != "invalid" || in.Report.Valid {
		t.Fatalf("anything at all: %+v", in)
	}
}

func TestTheDirectoryIsAskedOnlyWhenOneIsSet(t *testing.T) {
	app, _ := start(t)
	asked := []string{}
	app.Lookup = func(directory, kid string) (*aos.TrustKey, error) {
		asked = append(asked, directory+" "+kid)
		return nil, nil
	}
	in, _ := app.Open("x.hr", vector(t, "amine-benali-2028.hr"))
	if in.Directory != "none" || len(asked) != 0 || in.Report.Origin != "unknown" {
		t.Fatalf("no directory set: %+v %v", in, asked)
	}
	if err := app.SaveSettings("en", 10, true, "ftp://somewhere"); err == nil {
		t.Fatal("an address that is not https was taken")
	}
	if err := app.SaveSettings("en", 10, true, "https://directory.example.dz/"); err != nil {
		t.Fatal(err)
	}
	// the key of Atlas is this computer's own; only the other one is asked
	in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr"))
	if in.Directory != "asked" || len(asked) != 1 || !strings.HasPrefix(asked[0], "https://directory.example.dz NAZRWh3m") {
		t.Fatalf("directory set: %s %v", in.Directory, asked)
	}
	app.Lookup = func(string, string) (*aos.TrustKey, error) { return nil, errors.New("down") }
	if in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr")); in.Directory != "unreachable" {
		t.Fatalf("directory down: %s", in.Directory)
	}
	// the directory knows the key: the origin becomes known
	numidia := aos.Party{Name: "EURL Numidia Tech", Country: "DZ", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000031000000002"}}}
	app.Lookup = func(_, kid string) (*aos.TrustKey, error) {
		file, _ := aos.Open(vector(t, "amine-benali-2028.hr"))
		raw, _, _ := aos.ReadHeader(file.Segments[1])
		_, _, checks := aos.SealingOf(file.Segments[1], raw)
		return &aos.TrustKey{KID: kid, JWK: checks[0].JWK, Holder: numidia, Source: "registry"}, nil
	}
	if in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr")); in.Report.Origin != "known" || in.Report.Segments[1].Seals[0].Origin.Level != "T3" {
		t.Fatalf("with the directory: %+v", in.Report)
	}
}

func TestAProofForTheDirectory(t *testing.T) {
	app, key := start(t)
	expiry := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)
	challenge := "aos-directory-proof:v1:127.0.0.1:8190:42:" + key.KID + ":bm9uY2U:" + expiry
	c, err := app.ReadChallenge("  " + challenge + "\n")
	if err != nil || c.Directory != "127.0.0.1:8190" || c.Organisation != "42" || c.KID != key.KID || !c.Known || c.KeyName != "Atlas" || c.Expired {
		t.Fatalf("challenge read: %v %+v", err, c)
	}
	proof, err := app.Prove(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if ok, why := aos.CheckProof(proof, key.JWK, challenge); !ok {
		t.Fatalf("the proof does not hold: %s", why)
	}
	if strings.Count(proof, ".") != 2 || strings.Contains(proof, "F0d_10zYXE3y") {
		t.Fatal("the proof is not a compact JWS, or holds the private key")
	}
	// the reference implementation accepts it, when it is at hand
	seal := filepath.Join("..", "..", "..", "algeria-open-standard", "impl", "js", "src", "seal.mjs")
	if _, err := os.Stat(seal); err == nil {
		if _, err := exec.LookPath("node"); err == nil {
			abs, _ := filepath.Abs(seal)
			script := "import(process.argv[1]).then(m=>{const r=m.checkProof(process.argv[2],JSON.parse(process.argv[3]),process.argv[4]);if(!r.valid){console.error(r.why);process.exit(1)}})"
			jwk := "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + key.JWK.X + "\"}"
			if out, err := exec.Command("node", "-e", script, "file:///"+filepath.ToSlash(abs), proof, jwk, challenge).CombinedOutput(); err != nil {
				t.Fatalf("the reference refused the proof: %v\n%s", err, out)
			}
		}
	}
	for _, bad := range []string{"", "hello", "aos-directory-proof:v2:host:1:" + key.KID + ":n:" + expiry} {
		if _, err := app.Prove(bad); !errors.Is(err, ErrChallenge) {
			t.Fatalf("%q was proved: %v", bad, err)
		}
	}
	if _, err := app.Prove("aos-directory-proof:v1:host:1:" + strings.Repeat("A", 43) + ":n:" + expiry); !errors.Is(err, ErrOtherKey) {
		t.Fatalf("a challenge for another key was answered: %v", err)
	}
	if _, err := app.Prove("aos-directory-proof:v1:host:1:" + key.KID + ":n:2020-01-01T00:00:00Z"); !errors.Is(err, ErrExpired) {
		t.Fatalf("an expired challenge was answered: %v", err)
	}
	// the public file is the key.pub.json of the reference tool: the public members only
	public, _ := app.PublicFile(key.KID)
	if !strings.Contains(string(public), "\"x\": \"LcPhd92nFUPwgoNA2h1ob4OTczxJ3jZ32jnrrRQIy7E\"") || strings.Contains(string(public), "\"d\"") {
		t.Fatalf("public file: %s", public)
	}
}

func TestTheStoreLocksWhenNobodyIsThere(t *testing.T) {
	app, _ := start(t)
	in, _ := app.Open("x.hr", vector(t, "amine-benali-2026-unsealed.hr"))
	app.Tick()
	if !app.Store.Unlocked() {
		t.Fatal("locked while the person is there")
	}
	app.mu.Lock()
	app.active = time.Now().Add(-11 * time.Minute)
	app.mu.Unlock()
	app.Tick()
	if app.Store.Unlocked() {
		t.Fatal("still open after the delay")
	}
	if _, err := app.Inspection(in.ID); !errors.Is(err, ErrNoFile) {
		t.Fatal("a file stayed open behind the lock")
	}
}
