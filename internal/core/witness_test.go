package core

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/keystore"
)

// A stand-in for a key directory, over real HTTP: it publishes the key it
// seals with, answers about the keys it holds, and witnesses seals as AOS
// Trust, 5.8 says. What it receives is kept, to check what leaves the tool.

type standIn struct {
	t    *testing.T
	seed []byte
	jwk  aos.JWK
	kid  string
	srv  *httptest.Server

	mu sync.Mutex
	// keys the directory publishes, by their identifier
	keys map[string]aos.TrustKey
	// what it was sent
	asked   []string       // GET paths
	bodies  []string       // the bodies of POST /witness
	headers []http.Header  // their headers
	given   map[string]any // receipts by fingerprint and key
	log     []aos.LogEntry
	at      string // the time it writes
	refuse  string // a code to refuse with
}

func seedOf(t *testing.T, name string) []byte {
	t.Helper()
	var key struct {
		D string `json:"d"`
	}
	if err := json.Unmarshal(vector(t, "keys/"+name+".test-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	seed, err := base64.RawURLEncoding.DecodeString(key.D)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func newStandIn(t *testing.T, keyName string) *standIn {
	t.Helper()
	d := &standIn{t: t, seed: seedOf(t, keyName), keys: map[string]aos.TrustKey{}, given: map[string]any{}, at: "2027-03-01T09:30:00Z"}
	d.jwk, _ = aos.PublicOfSeed(d.seed)
	d.kid, _ = aos.KeyID(d.jwk)
	d.srv = httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *standIn) name() string { return aos.DirectoryName(d.srv.URL) }

func (d *standIn) publish(key keystore.Key, change func(k *aos.TrustKey)) {
	jwk := key.JWK
	entry := aos.TrustKey{KID: key.KID, JWK: &jwk, Holder: key.Holder, Source: "registry", ValidFrom: "2026-01-01T00:00:00Z"}
	if change != nil {
		change(&entry)
	}
	d.mu.Lock()
	d.keys[key.KID] = entry
	d.mu.Unlock()
}

func (d *standIn) sealed(payload []byte) map[string]any {
	b64 := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "aos-directory+jws", "kid": d.kid})
	input := b64.EncodeToString(head) + "." + b64.EncodeToString(payload)
	return map[string]any{"payload": b64.EncodeToString(payload), "signatures": []map[string]string{{"protected": b64.EncodeToString(head), "signature": b64.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(d.seed), []byte(input)))}}}
}

func (d *standIn) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(status int, code string) {
		answer(status, map[string]any{"error": map[string]string{"code": code, "message": code}})
	}
	if r.Method == http.MethodGet {
		d.asked = append(d.asked, r.URL.Path)
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/.well-known/aos/directory-key.json":
		answer(200, map[string]any{"kid": d.kid, "jwk": d.jwk})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/keys/"):
		key, ok := d.keys[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/keys/"), ".json")]
		if !ok {
			fail(404, "not_found")
			return
		}
		payload, _ := json.Marshal(key)
		answer(200, d.sealed(payload))
	case r.Method == http.MethodPost && r.URL.Path == "/witness":
		body, _ := io.ReadAll(r.Body)
		d.bodies, d.headers = append(d.bodies, string(body)), append(d.headers, r.Header.Clone())
		if d.refuse != "" {
			fail(403, d.refuse)
			return
		}
		ask := aos.ReadWitnessRequest(string(body), d.name())
		if ask.Code != "" {
			fail(400, ask.Code)
			return
		}
		key, ok := d.keys[ask.KID]
		if !ok {
			fail(404, "unknown_key")
			return
		}
		if !ask.Holds(*key.JWK) {
			fail(403, "signature_invalid")
			return
		}
		if key.RevokedAt != "" || key.ValidUntil != "" {
			fail(403, "key_not_active")
			return
		}
		if receipt, again := d.given[ask.KID+" "+ask.Fingerprint]; again {
			answer(200, map[string]any{"receipt": receipt})
			return
		}
		entry := aos.LogEntry{Seq: int64(len(d.log) + 1), At: d.at, Kind: "seal-witnessed", Detail: json.RawMessage(`{"fingerprint":"` + ask.Fingerprint + `"}`)}
		if n := len(d.log); n > 0 {
			previous := d.log[n-1].Hash
			entry.Previous = &previous
		}
		entry.Hash = entry.HashOf()
		d.log = append(d.log, entry)
		receipt, err := aos.MakeReceipt(aos.ReceiptClaim{Fingerprint: ask.Fingerprint, KID: ask.KID, WitnessedAt: entry.At, Directory: d.name(), Log: aos.LogPlace{Seq: entry.Seq, Hash: entry.Hash}}, d.seed)
		if err != nil {
			d.t.Error(err)
		}
		d.given[ask.KID+" "+ask.Fingerprint] = receipt
		answer(201, map[string]any{"receipt": receipt})
	default:
		fail(404, "not_found")
	}
}

// with sets a directory in the application the way the person does: its key is looked at, then confirmed.
func with(t *testing.T, app *App, d *standIn) {
	t.Helper()
	look, err := app.LookDirectory(d.srv.URL + "/")
	if err != nil || look.KID != d.kid || look.Pinned || look.Name != d.name() {
		t.Fatalf("looking at the directory: %v %+v", err, look)
	}
	if err := app.PinDirectory(look.Address, look.JWK); err != nil {
		t.Fatal(err)
	}
}

func sealExample(t *testing.T, app *App, key keystore.Key) *Inspection {
	t.Helper()
	in, err := app.Open("amine-benali-2026-unsealed.hr", vector(t, "amine-benali-2026-unsealed.hr"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := app.Seal(in.ID, key.KID, "")
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func timeOf(in *Inspection) *aos.SealTime {
	n := len(in.Report.Segments)
	return in.Report.Segments[n-1].Seals[0].Time
}

func TestASealIsWitnessedAtOnceWhenTheDirectoryAnswers(t *testing.T) {
	app, key := start(t)
	d := newStandIn(t, "aos-test-directory")
	d.publish(key, nil)
	with(t, app, d)

	sealed := sealExample(t, app, key)
	if sealed.Witness == nil || sealed.Witness.Status != "witnessed" || sealed.Witness.At != d.at || sealed.Witness.Directory != d.name() {
		t.Fatalf("witnessing: %+v", sealed.Witness)
	}
	when := timeOf(sealed)
	if when.Status != "proven" || when.At != d.at || when.By == nil || when.By.KID != d.kid || when.Log == nil || when.Log.Seq != 1 {
		t.Fatalf("the time of the seal: %+v", when)
	}
	if !sealed.Report.Valid || sealed.Report.Sealed != "all" || sealed.Report.Origin != "known" || sealed.CanWitness {
		t.Fatalf("the witnessed file: %+v", sealed.Report)
	}
	// the receipt is in the log of the directory, at the entry it names
	_, seals, _ := aos.SealsOf(mustBytes(t, app, sealed.ID), 0)
	if seals[0].Fingerprint != "sha-256:f805d629d9ab45fa9fe39fabf3d7ad8a4c31c352580888bf9e87b0c0dd4900bf" {
		t.Fatalf("fingerprint %s", seals[0].Fingerprint)
	}
	journal := app.Journal()
	if len(journal) != 1 || journal[0].Witness != "witnessed" || journal[0].WitnessedAt != d.at || journal[0].Fingerprint != seals[0].Fingerprint || journal[0].Digest != sealed.Digest {
		t.Fatalf("journal: %+v", journal)
	}
}

func mustBytes(t *testing.T, app *App, id string) []byte {
	t.Helper()
	_, data, err := app.Bytes(id)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// What leaves the computer to have a seal witnessed is the signed fingerprint
// and nothing else: no file, no header, no name of a person or of a company.
func TestNothingButTheSignedFingerprintIsSent(t *testing.T) {
	app, key := start(t)
	d := newStandIn(t, "aos-test-directory")
	d.publish(key, nil)
	with(t, app, d)
	sealExample(t, app, key)

	if len(d.bodies) != 1 {
		t.Fatalf("%d requests to /witness, want 1", len(d.bodies))
	}
	body, header := d.bodies[0], d.headers[0]
	parts := strings.Split(body, ".")
	if len(parts) != 3 || strings.ContainsAny(body, " \n\r\t{}") {
		t.Fatalf("the body is not a compact JWS alone: %q", body)
	}
	b64 := base64.RawURLEncoding
	head, _ := b64.DecodeString(parts[0])
	payload, _ := b64.DecodeString(parts[1])
	if got, want := string(head), `{"alg":"EdDSA","typ":"aos-witness-request+jws","kid":"`+key.KID+`"}`; got != want {
		t.Fatalf("header %s", got)
	}
	if got, want := string(payload), `{"fingerprint":"sha-256:f805d629d9ab45fa9fe39fabf3d7ad8a4c31c352580888bf9e87b0c0dd4900bf","directory":"`+d.name()+`"}`; got != want {
		t.Fatalf("payload %s", got)
	}
	if signature, _ := b64.DecodeString(parts[2]); len(signature) != ed25519.SignatureSize {
		t.Fatalf("signature of %d bytes", len(signature))
	}
	// nothing of the file, of the person or of the company, in the body or beside it
	for _, secret := range []string{"Amine", "Benali", "Atlas", "000016000000001", "segment", "parts/", "amine-benali"} {
		if strings.Contains(body, secret) || strings.Contains(string(head), secret) || strings.Contains(string(payload), secret) {
			t.Errorf("the request carries %q", secret)
		}
	}
	if header.Get("Content-Type") != "application/jose" || header.Get("User-Agent") != "aos-signer" || header.Get("Cookie") != "" || header.Get("Authorization") != "" {
		t.Fatalf("headers: %v", header)
	}
	for name := range header {
		switch name {
		case "Content-Type", "User-Agent", "Accept", "Content-Length", "Accept-Encoding":
		default:
			t.Errorf("an unexpected header left the computer: %s", name)
		}
	}
	// and of the keys of others, the directory is asked by their identifier alone
	for _, path := range d.asked {
		if path != "/.well-known/aos/directory-key.json" && !strings.HasPrefix(path, "/keys/") {
			t.Errorf("an unexpected address was asked: %s", path)
		}
	}
}

func TestASealIsSetWhateverTheDirectoryAnswers(t *testing.T) {
	cases := []struct {
		name         string
		prepare      func(t *testing.T, app *App, key keystore.Key)
		status, code string
		canWitness   bool
	}{
		{"no directory set", func(*testing.T, *App, keystore.Key) {}, "not-set", "", false},
		{"key not published", func(t *testing.T, app *App, key keystore.Key) {
			with(t, app, newStandIn(t, "aos-test-directory"))
		}, "refused", "unknown_key", true},
		{"key no longer active", func(t *testing.T, app *App, key keystore.Key) {
			d := newStandIn(t, "aos-test-directory")
			d.publish(key, func(k *aos.TrustKey) { k.ValidUntil = "2026-12-31T00:00:00Z" })
			with(t, app, d)
		}, "refused", "key_not_active", true},
		{"directory not reachable", func(t *testing.T, app *App, key keystore.Key) {
			d := newStandIn(t, "aos-test-directory")
			d.publish(key, nil)
			with(t, app, d)
			d.srv.Close()
		}, "unreachable", "", true},
		{"directory seals with another key than the one confirmed", func(t *testing.T, app *App, key keystore.Key) {
			d := newStandIn(t, "aos-test-directory")
			d.publish(key, nil)
			with(t, app, d)
			// the directory changes its key after the person confirmed the first
			other := seedOf(t, "unknown-directory")
			d.mu.Lock()
			d.seed = other
			d.jwk, _ = aos.PublicOfSeed(other)
			d.kid, _ = aos.KeyID(d.jwk)
			d.mu.Unlock()
		}, "key-changed", "", true},
		{"directory set, its key never confirmed", func(t *testing.T, app *App, key keystore.Key) {
			app.mu.Lock()
			app.settings.Directory = "https://directory.example"
			app.mu.Unlock()
		}, "unconfirmed", "", false},
	}
	for _, c := range cases {
		app, key := start(t)
		c.prepare(t, app, key)
		sealed := sealExample(t, app, key)
		if sealed.Witness == nil || sealed.Witness.Status != c.status || sealed.Witness.Code != c.code {
			t.Errorf("%s: witnessing %+v, want %s %s", c.name, sealed.Witness, c.status, c.code)
			continue
		}
		if when := timeOf(sealed); when.Status != "declared" || !sealed.Report.Valid || sealed.Report.Sealed != "all" {
			t.Errorf("%s: the file is not sealed with a declared date: %+v", c.name, sealed.Report)
		}
		if sealed.CanWitness != c.canWitness {
			t.Errorf("%s: canWitness %v", c.name, sealed.CanWitness)
		}
		if journal := app.Journal(); len(journal) != 1 || journal[0].Witness != c.status || journal[0].WitnessedAt != "" || journal[0].WitnessCode != c.code {
			t.Errorf("%s: journal %+v", c.name, journal)
		}
	}
}

func TestASealIsWitnessedLater(t *testing.T) {
	app, key := start(t)
	d := newStandIn(t, "aos-test-directory")
	with(t, app, d)
	// sealed while the directory does not publish the key yet
	sealed := sealExample(t, app, key)
	if sealed.Witness.Status != "refused" || !sealed.CanWitness {
		t.Fatalf("first: %+v", sealed.Witness)
	}
	// still refused: the same file comes back, with the answer of the directory
	same, err := app.WitnessFile(sealed.ID)
	if err != nil || same.ID != sealed.ID || same.Witness.Status != "refused" || same.Witness.Code != "unknown_key" {
		t.Fatalf("asked again too early: %v %+v", err, same)
	}
	// the key is deposited; the file is opened again later, as a person would, and witnessed
	d.publish(key, nil)
	d.at = "2027-03-05T08:00:00Z"
	opened, _ := app.Open("amine-benali-2026.hr", mustBytes(t, app, sealed.ID))
	if !opened.CanWitness || opened.Witness != nil || timeOf(opened).Status != "declared" {
		t.Fatalf("the sealed file, opened again: %+v", opened)
	}
	witnessed, err := app.WitnessFile(opened.ID)
	if err != nil || witnessed.ID == opened.ID || witnessed.Witness.Status != "witnessed" || witnessed.Witness.At != d.at || witnessed.CanWitness {
		t.Fatalf("witnessed later: %v %+v", err, witnessed)
	}
	if when := timeOf(witnessed); when.Status != "proven" || when.At != d.at {
		t.Fatalf("time: %+v", when)
	}
	// nothing but seals.json changed, and in it neither string of the seal
	before, _ := aos.ReadZip(mustBytes(t, app, opened.ID), aos.DefaultLimits)
	after, _ := aos.ReadZip(mustBytes(t, app, witnessed.ID), aos.DefaultLimits)
	for i := range before {
		if before[i].Name != after[i].Name || (!strings.HasSuffix(before[i].Name, "seals.json") && string(before[i].Data) != string(after[i].Data)) {
			t.Fatalf("%s changed", before[i].Name)
		}
	}
	// the journal keeps the line of the seal as it was set, and gains the line of its witnessing, the latest first
	journal := app.Journal()
	if len(journal) != 2 || journal[0].Act != "witness" || journal[0].Witness != "witnessed" || journal[0].WitnessedAt != d.at || journal[0].Fingerprint != journal[1].Fingerprint || journal[0].Digest != witnessed.Digest {
		t.Fatalf("journal: %+v", journal)
	}
	if journal[1].Act != "" || journal[1].Witness != "refused" || journal[1].WitnessCode != "unknown_key" || journal[1].WitnessedAt != "" || journal[1].Digest != sealed.Digest {
		t.Fatalf("the line of the seal was rewritten: %+v", journal[1])
	}
	// asked once more, there is nothing left to witness
	if _, err := app.WitnessFile(witnessed.ID); err != ErrNothingToWitness {
		t.Fatalf("witnessed twice: %v", err)
	}
	// a seal of someone else is not one this computer can have witnessed
	foreign, _ := app.Open("x.hr", vector(t, "amine-benali-2031-revoked-key.hr"))
	if foreign.CanWitness {
		t.Fatal("a seal made with a key that is not here was offered for witnessing")
	}
	if _, err := app.WitnessFile(foreign.ID); err != ErrNothingToWitness {
		t.Fatalf("a seal of someone else: %v", err)
	}
}

// A seal set elsewhere with a key of this store (the reference tool, another
// computer) and witnessed from here has its line in the journal too.
func TestASealSetElsewhereIsWitnessedFromHere(t *testing.T) {
	app, key := start(t)
	d := newStandIn(t, "aos-test-directory")
	d.publish(key, nil)
	with(t, app, d)
	in, _ := app.Open("amine-benali-2026.hr", vector(t, "amine-benali-2026.hr"))
	if !in.CanWitness {
		t.Fatalf("the example sealed with the key of the store: %+v", in)
	}
	out, err := app.WitnessFile(in.ID)
	if err != nil || out.Witness.Status != "witnessed" {
		t.Fatalf("%v %+v", err, out)
	}
	if journal := app.Journal(); len(journal) != 1 || journal[0].Act != "witness" || journal[0].WitnessedAt != d.at || journal[0].KeyName != "Atlas" {
		t.Fatalf("journal: %+v", journal)
	}
	// the store locked: a request cannot be signed, and the file is left as it was
	in, _ = app.Open("amine-benali-2028.hr", vector(t, "amine-benali-2028.hr"))
	app.Store.Lock()
	if _, err := app.WitnessFile(in.ID); err != keystore.ErrLocked {
		t.Fatalf("locked: %v", err)
	}
}

func TestTheDirectoryIsBelievedOnlyUnderTheKeyThatWasConfirmed(t *testing.T) {
	app, _ := start(t)
	d := newStandIn(t, "aos-test-directory")
	numidia := keystore.Key{KID: "NAZRWh3mvzqjvDMiuvTDBkspuBLzjAtSzsS9av1peVY", Holder: aos.Party{Name: "EURL Numidia Tech", Country: "DZ", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000031000000002"}}}}
	numidia.JWK, _ = aos.PublicOfSeed(seedOf(t, "numidia-tech"))
	d.publish(numidia, nil)

	// no directory: nothing is asked
	in, _ := app.Open("x.hr", vector(t, "amine-benali-2028.hr"))
	if in.Directory != "none" || len(d.asked) != 0 || in.Report.Origin != "unknown" {
		t.Fatalf("no directory set: %s %v", in.Directory, d.asked)
	}
	if _, err := app.LookDirectory("ftp://somewhere"); err != ErrDirectoryAddress {
		t.Fatalf("an address that is not https was taken: %v", err)
	}
	if err := app.PinDirectory("http://directory.example", d.jwk); err != ErrDirectoryAddress {
		t.Fatalf("a plain http address away from this computer was taken: %v", err)
	}
	with(t, app, d)
	if s := app.Settings(); s.Directory != d.srv.URL || s.DirectoryKey != d.kid || len(s.Directories) != 1 {
		t.Fatalf("settings: %+v", s)
	}
	if state, kid := app.CheckDirectory(); state != "same" || kid != d.kid {
		t.Fatalf("check: %s %s", state, kid)
	}
	// the key of Atlas is this computer's own; only the other one is asked, by its identifier, and the origin becomes known
	d.asked = nil
	in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr"))
	if in.Directory != "asked" || len(d.asked) != 1 || d.asked[0] != "/keys/"+numidia.KID+".json" || in.Report.Origin != "known" || in.Report.Segments[1].Seals[0].Origin.Level != "T3" {
		t.Fatalf("directory set: %s %v %+v", in.Directory, d.asked, in.Report)
	}
	// the settings are kept across starts, the confirmed key with them
	again, _ := New(app.dir)
	if s := again.Settings(); s.DirectoryKey != d.kid || len(s.Directories) != 1 || s.Directories[0].JWK.X != d.jwk.X {
		t.Fatalf("settings read again: %+v", s)
	}

	// the directory starts sealing with another key: its answers are no longer believed, and the person is told
	first := d.kid
	other := seedOf(t, "unknown-directory")
	d.mu.Lock()
	d.seed = other
	d.jwk, _ = aos.PublicOfSeed(other)
	d.kid, _ = aos.KeyID(d.jwk)
	d.mu.Unlock()
	if in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr")); in.Directory != "changed" || in.Report.Origin != "unknown" {
		t.Fatalf("the directory changed its key: %s %s", in.Directory, in.Report.Origin)
	}
	if state, kid := app.CheckDirectory(); state != "changed" || kid != d.kid {
		t.Fatalf("check: %s %s", state, kid)
	}
	// the person confirms the new key: answers are believed again, and the earlier key stays for the receipts made under it
	with(t, app, d)
	s := app.Settings()
	if s.DirectoryKey != d.kid || len(s.Directories) != 2 || s.Directories[0].KID != d.kid || s.Directories[1].KID != first {
		t.Fatalf("after confirming the new key: %+v", s)
	}
	if in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr")); in.Directory != "asked" || in.Report.Origin != "known" {
		t.Fatalf("with the new key: %s %s", in.Directory, in.Report.Origin)
	}
	// the key in use is not forgotten while the directory is set; an earlier one is
	_ = app.ForgetDirectoryKey(d.kid)
	_ = app.ForgetDirectoryKey(first)
	if s = app.Settings(); len(s.Directories) != 1 || s.Directories[0].KID != d.kid {
		t.Fatalf("after forgetting: %+v", s.Directories)
	}
	// down: said as such, and nothing is believed meanwhile
	d.srv.Close()
	if in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr")); in.Directory != "unreachable" || in.Report.Origin != "unknown" {
		t.Fatalf("directory down: %s", in.Directory)
	}
	if state, _ := app.CheckDirectory(); state != "unreachable" {
		t.Fatalf("check, down: %s", state)
	}
	if err := app.ClearDirectory(); err != nil {
		t.Fatal(err)
	}
	if in, _ = app.Open("x.hr", vector(t, "amine-benali-2028.hr")); in.Directory != "none" {
		t.Fatalf("directory unset: %s", in.Directory)
	}
}

// A receipt made under a key that was confirmed stays believed after the
// directory moved to another key, and stops being believed when the person
// forgets that key.
func TestAnEarlierKeyOfTheDirectoryStillReadsItsReceipts(t *testing.T) {
	app, key := start(t)
	d := newStandIn(t, "aos-test-directory")
	d.publish(key, nil)
	with(t, app, d)
	sealed := sealExample(t, app, key)
	data := mustBytes(t, app, sealed.ID)
	first := d.kid

	other := seedOf(t, "unknown-directory")
	d.mu.Lock()
	d.seed = other
	d.jwk, _ = aos.PublicOfSeed(other)
	d.kid, _ = aos.KeyID(d.jwk)
	d.mu.Unlock()
	with(t, app, d)
	in, _ := app.Open("x.hr", data)
	if when := timeOf(in); when.Status != "proven" || when.By.KID != first {
		t.Fatalf("an old receipt under the earlier key: %+v", when)
	}
	_ = app.ForgetDirectoryKey(first)
	in, _ = app.Open("x.hr", data)
	if when := timeOf(in); when.Status != "declared" || !strings.Contains(findingCodes(in.Report), "witness-unknown") {
		t.Fatalf("after forgetting the earlier key: %+v %s", when, findingCodes(in.Report))
	}
}

func findingCodes(r *aos.Report) string {
	out := []string{}
	for _, f := range r.Findings {
		out = append(out, f.Code)
	}
	return strings.Join(out, ",")
}

// The published examples that bear receipts are read here as the standard
// says, once the person believes the test directory.
func TestTheWitnessedExamplesInTheWindow(t *testing.T) {
	app, _ := start(t)
	jwk, _ := aos.PublicOfSeed(seedOf(t, "aos-test-directory"))
	if err := app.PinDirectory("https://directory.example", jwk); err != nil {
		t.Fatal(err)
	}
	app.Lookup = func(string, aos.Directory, string) (*aos.TrustKey, error) { return nil, nil }
	in, _ := app.Open("x.hr", vector(t, "amine-benali-2026-witnessed.hr"))
	if when := timeOf(in); when.Status != "proven" || when.At != "2026-06-30T15:00:07Z" || when.By.Name != "directory.example" || in.CanWitness {
		t.Fatalf("the witnessed example: %+v", when)
	}
	in, _ = app.Open("x.hr", vector(t, "amine-benali-2026-witness-of-another-seal.hr"))
	if in.Report.Valid || in.Report.Integrity != "broken" || !strings.Contains(findingCodes(in.Report), "witness-invalid") {
		t.Fatalf("the receipt of another seal: %+v", in.Report)
	}
	// the key of Hoggar Transport, revoked in the directory: believed with its receipt, refused without
	hoggar := aos.TrustKey{KID: "xXKX0IHNBmkQsheSieGOqkAgL8_e9EV_CgoOecAeCrs", Holder: aos.Party{Name: "SARL Hoggar Transport", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000011000000004"}}}, Source: "registry", ValidFrom: "2030-02-01T09:00:00Z", RevokedAt: "2032-03-01T00:00:00Z", RevocationReason: "compromised"}
	app.Lookup = func(_ string, _ aos.Directory, kid string) (*aos.TrustKey, error) {
		if kid != hoggar.KID {
			return nil, nil
		}
		k := hoggar
		return &k, nil
	}
	in, _ = app.Open("x.hr", vector(t, "amine-benali-2031-revoked-key-witnessed.hr"))
	if !in.Report.Valid || in.Report.Origin != "known" || findingCodes(in.Report) != "origin-note" {
		t.Fatalf("revoked key, witnessed before: %+v", in.Report)
	}
	in, _ = app.Open("x.hr", vector(t, "amine-benali-2031-revoked-key.hr"))
	if in.Report.Valid || in.Report.Origin != "refused" || findingCodes(in.Report) != "origin-revoked" {
		t.Fatalf("revoked key, no receipt: %+v", in.Report)
	}
}

// A file sealed and witnessed through the application is accepted by the
// reference tool, which reads its time as proven. It needs node and the
// repository of the standard beside this one; skipped otherwise.
func TestTheReferenceReadsTheTimeOfASealWitnessedHere(t *testing.T) {
	cli := filepath.Join("..", "..", "..", "algeria-open-standard", "impl", "js", "src", "cli.mjs")
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	if _, err := exec.Command("node", cli, "--help").CombinedOutput(); err != nil && !strings.Contains(err.Error(), "exit status") {
		t.Skip("the reference implementation is not beside this repository")
	}
	app, key := start(t)
	// the test directory of the examples, so that the trust store of the examples believes the receipt
	d := newStandIn(t, "aos-test-directory")
	d.publish(key, nil)
	d.at = "2026-06-30T15:00:11Z"
	with(t, app, d)
	sealed := sealExample(t, app, key)
	if sealed.Witness.Status != "witnessed" {
		t.Fatalf("%+v", sealed.Witness)
	}
	file := filepath.Join(t.TempDir(), "witnessed.hr")
	if err := os.WriteFile(file, mustBytes(t, app, sealed.ID), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", cli, "verify", file, "--trust", filepath.Join("..", "aos", "testdata", "trust.json")).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "valid, sealed") || !strings.Contains(string(out), "time proven by AOS test directory at 2026-06-30T15:00:11Z (entry 1 of its log)") {
		t.Fatalf("the reference: %v\n%s", err, out)
	}
}

// Against a directory that really runs, not a stand-in: set AOS_DIRECTORY to
// its address and AOS_DIRECTORY_KEYFILE to the key.json of a key it publishes
// as active for the issuer of the unsealed example (SARL Atlas Conseil, NIF
// 000016000000001). Skipped otherwise. It leaves one witnessed seal in the log
// of that directory.
func TestAgainstARunningDirectory(t *testing.T) {
	address, keyFile := os.Getenv("AOS_DIRECTORY"), os.Getenv("AOS_DIRECTORY_KEYFILE")
	if address == "" || keyFile == "" {
		t.Skip("no running directory was named")
	}
	secret, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	app, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Create("a passphrase long enough"); err != nil {
		t.Fatal(err)
	}
	key, err := app.Store.Import(secret, "Published", atlas)
	if err != nil {
		t.Fatal(err)
	}
	look, err := app.LookDirectory(address)
	if err != nil {
		t.Fatalf("looking at the directory: %v", err)
	}
	if err := app.PinDirectory(look.Address, look.JWK); err != nil {
		t.Fatal(err)
	}
	t.Logf("directory %s seals with %s", look.Name, look.KID)
	sealed := sealExample(t, app, key)
	if sealed.Witness == nil || sealed.Witness.Status != "witnessed" {
		t.Fatalf("the directory did not witness the seal: %+v", sealed.Witness)
	}
	when := timeOf(sealed)
	if when.Status != "proven" || when.By == nil || when.By.KID != look.KID || when.Log == nil || when.Log.Seq < 1 {
		t.Fatalf("the time of the seal: %+v", when)
	}
	t.Logf("witnessed at %s, entry %d of the log", when.At, when.Log.Seq)
	// asked again for the same seal, the directory gives the first receipt: the same time
	again := sealExample(t, app, key)
	if again.Witness.Status != "witnessed" || again.Witness.At != sealed.Witness.At {
		t.Fatalf("witnessed twice: %+v, first %+v", again.Witness, sealed.Witness)
	}
	// another computer, which holds no key: it learns from the directory whose key sealed, and reads the time as proven
	reader, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.PinDirectory(look.Address, look.JWK); err != nil {
		t.Fatal(err)
	}
	in, err := reader.Open("received.hr", mustBytes(t, app, sealed.ID))
	if err != nil {
		t.Fatal(err)
	}
	seal := in.Report.Segments[0].Seals[0]
	if in.Directory != "asked" || !in.Report.Valid || in.Report.Origin != "known" || seal.Origin.Level != "T3" || seal.Time.Status != "proven" || seal.Time.At != sealed.Witness.At {
		t.Fatalf("as another computer reads it: directory %s, %+v, origin %+v, time %+v", in.Directory, in.Report.Findings, seal.Origin, seal.Time)
	}
	// and the receipt is in the public log of the directory, at the entry it names
	var log struct {
		Payload string `json:"payload"`
	}
	var entries struct {
		Entries []aos.LogEntry `json:"entries"`
	}
	if status, err := fetch(look.Address+"/log.json", &log); err == nil && status == 200 && log.Payload != "" {
		raw, _ := base64.RawURLEncoding.DecodeString(log.Payload)
		_ = json.Unmarshal(raw, &entries)
	} else if _, err := fetch(look.Address+"/log.json", &entries); err != nil {
		t.Logf("the public log could not be read: %v", err)
	}
	if len(entries.Entries) > 0 {
		_, seals, _ := aos.SealsOf(mustBytes(t, app, sealed.ID), 0)
		found := aos.CheckReceipt(receiptOf(t, seals[0].Entry), seals[0].Entry, app.believed())
		if why := aos.CheckReceiptAgainstLog(found, seals[0].Fingerprint, entries.Entries); why != "" {
			t.Fatalf("the receipt against the public log: %s", why)
		}
		t.Logf("the receipt is entry %d of the public log, with the hash it gives", found.Log.Seq)
	} else {
		t.Log("the public log gave no entries in a form read here: the receipt was not checked against it")
	}
}

func receiptOf(t *testing.T, entry aos.SealEntry) string {
	t.Helper()
	var header struct {
		Evidence []struct {
			Type    string `json:"type"`
			Receipt string `json:"receipt"`
		} `json:"aosEvidence"`
	}
	if err := json.Unmarshal(entry.Header, &header); err != nil || len(header.Evidence) == 0 {
		t.Fatalf("the seal bears no receipt: %s", entry.Header)
	}
	return header.Evidence[0].Receipt
}
