package localapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/core"
	"github.com/algeria-open-standard/signer/internal/keystore"
)

const (
	host   = "127.0.0.1:47615"
	ojoor  = "https://app.ojoor.example"
	nobody = "https://elsewhere.example"
)

type bench struct {
	t      *testing.T
	app    *core.App
	api    http.Handler
	key    keystore.Key
	seed   string
	bodies [][]byte
	dir    string
}

func start(t *testing.T) *bench {
	t.Helper()
	dir := t.TempDir()
	app, err := core.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Create("a passphrase long enough"); err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(filepath.Join("..", "aos", "testdata", "keys", "atlas-conseil.test-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	var jwk struct{ D string }
	_ = json.Unmarshal(file, &jwk)
	key, err := app.Store.Import(file, "Atlas", aos.Party{Name: "SARL Atlas Conseil", Country: "DZ", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000016000000001"}}})
	if err != nil {
		t.Fatal(err)
	}
	return &bench{t: t, app: app, api: (&Server{App: app, Port: 47615}).Handler(), key: key, seed: jwk.D, dir: dir}
}

type call struct {
	method, path, origin, token, host string
	body                              []byte
	headers                           map[string]string
	bare                              bool // a POST without the header of the API
}

func (b *bench) do(c call) (*http.Response, []byte) {
	b.t.Helper()
	r := httptest.NewRequest(c.method, "http://"+host+c.path, bytes.NewReader(c.body))
	r.Host = host
	if c.host != "" {
		r.Host = c.host
	}
	if c.origin != "" {
		r.Header.Set("Origin", c.origin)
	}
	if c.token != "" {
		r.Header.Set("Authorization", "Bearer "+c.token)
	}
	if (c.method == http.MethodPost || c.method == http.MethodDelete) && !c.bare {
		r.Header.Set("X-AOS-Signer", "1")
	}
	for k, v := range c.headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	b.api.ServeHTTP(w, r)
	res := w.Result()
	body, _ := io.ReadAll(res.Body)
	b.bodies = append(b.bodies, body)
	return res, body
}

func field(t *testing.T, body []byte, name string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	s, _ := m[name].(string)
	return s
}

func unsealed(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "aos", "testdata", "amine-benali-2026-unsealed.hr"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// allow makes Ojoor's origin an allowed requester, as the person does in the window.
func (b *bench) allow() {
	b.t.Helper()
	res, body := b.do(call{method: "POST", path: "/v1/access", origin: ojoor})
	if res.StatusCode != http.StatusAccepted {
		b.t.Fatalf("access: %d %s", res.StatusCode, body)
	}
	if _, err := b.app.Approve(field(b.t, body, "id"), ""); err != nil {
		b.t.Fatal(err)
	}
}

func TestOnlyThisComputerByItsOwnNameIsAnswered(t *testing.T) {
	b := start(t)
	// a site made to resolve to 127.0.0.1 names its own host: refused
	if res, _ := b.do(call{method: "GET", path: "/v1/status", host: "evil.example:47615"}); res.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("another host was answered: %d", res.StatusCode)
	}
	if res, _ := b.do(call{method: "GET", path: "/v1/status", host: "localhost:47615"}); res.StatusCode != http.StatusOK {
		t.Fatalf("localhost was refused: %d", res.StatusCode)
	}
	for _, origin := range []string{"null", "http://app.ojoor.example", "file://", "https://a.example/path"} {
		if res, _ := b.do(call{method: "GET", path: "/v1/status", origin: origin}); res.StatusCode != http.StatusForbidden {
			t.Fatalf("origin %q was answered: %d", origin, res.StatusCode)
		}
	}
}

func TestAnUnknownOriginLearnsTheToolIsThereAndNothingElse(t *testing.T) {
	b := start(t)
	res, body := b.do(call{method: "GET", path: "/v1/status", origin: nobody})
	if res.StatusCode != http.StatusOK || res.Header.Get("Access-Control-Allow-Origin") != nobody || strings.Contains(string(body), "locked") || strings.Contains(string(body), "keys") {
		t.Fatalf("status for an unknown origin: %d %s", res.StatusCode, body)
	}
	// it may not ask for a seal, and the browser is told nothing it could read
	res, _ = b.do(call{method: "POST", path: "/v1/seals", origin: nobody, body: unsealed(t)})
	if res.StatusCode != http.StatusForbidden || res.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("a seal was asked by an unknown origin: %d", res.StatusCode)
	}
	if res, _ := b.do(call{method: "OPTIONS", path: "/v1/seals", origin: nobody, headers: map[string]string{"Access-Control-Request-Method": "POST"}}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("preflight of an unknown origin: %d", res.StatusCode)
	}
	if len(b.app.Requests()) != 0 || len(b.app.Journal()) != 0 {
		t.Fatal("something was asked of the person, or sealed")
	}
}

func TestThePreflightOfAPageOnThePublicNetwork(t *testing.T) {
	b := start(t)
	b.allow()
	res, _ := b.do(call{method: "OPTIONS", path: "/v1/seals", origin: ojoor, headers: map[string]string{"Access-Control-Request-Method": "POST", "Access-Control-Request-Private-Network": "true"}})
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Access-Control-Allow-Origin") != ojoor || res.Header.Get("Access-Control-Allow-Private-Network") != "true" || !strings.Contains(res.Header.Get("Access-Control-Allow-Headers"), "X-AOS-Signer") {
		t.Fatalf("preflight: %d %v", res.StatusCode, res.Header)
	}
	// a form of another site cannot send the header: its request stops here
	if res, _ := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t), bare: true}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a POST without the header was taken: %d", res.StatusCode)
	}
}

func TestASealWaitsForThePersonAndIsNeverSetWithoutThem(t *testing.T) {
	b := start(t)
	b.allow()
	if res, body := b.do(call{method: "GET", path: "/v1/status", origin: ojoor}); !strings.Contains(string(body), `"allowed":true`) || !strings.Contains(string(body), `"locked":false`) {
		t.Fatalf("status of an allowed origin: %d %s", res.StatusCode, body)
	}
	res, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t), headers: map[string]string{"X-AOS-Filename": "amine%20benali.hr"}})
	if res.StatusCode != http.StatusAccepted || field(t, body, "status") != "pending" {
		t.Fatalf("seal request: %d %s", res.StatusCode, body)
	}
	id := field(t, body, "id")
	// nothing is sealed yet, and the file is not there
	if _, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); field(t, body, "status") != "pending" {
		t.Fatalf("state: %s", body)
	}
	if res, _ := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor}); res.StatusCode != http.StatusConflict {
		t.Fatalf("a file was given before the approval: %d", res.StatusCode)
	}
	if len(b.app.Journal()) != 0 {
		t.Fatal("a seal was set without the person")
	}
	// the window shows who asks and whose file it is
	waiting := b.app.Requests()
	if len(waiting) != 1 || waiting[0].Requester != ojoor || waiting[0].File.Person != "Amine Benali" || waiting[0].File.Issuer.Name != "SARL Atlas Conseil" || waiting[0].File.Name != "amine benali.hr" {
		t.Fatalf("what the person sees: %+v", waiting)
	}
	// another requester cannot see or take this request
	if res, _ := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: nobody}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("another origin saw the request: %d", res.StatusCode)
	}
	// locked: the approval itself needs the passphrase
	b.app.Store.Lock()
	if _, err := b.app.Approve(id, b.key.KID); err == nil {
		t.Fatal("a seal was set while the store was locked")
	}
	if err := b.app.Store.Unlock("a passphrase long enough"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.app.Approve(id, b.key.KID); err != nil {
		t.Fatal(err)
	}
	if _, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); field(t, body, "status") != "approved" {
		t.Fatalf("state after approval: %s", body)
	}
	res, sealed := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor})
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/vnd.aos.hr+zip" {
		t.Fatalf("the sealed file: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	report := aos.VerifyHR(sealed, aos.Trust{})
	if !report.Valid || report.Sealed != "all" || report.Segments[0].Seals[0].KeyID != b.key.KID {
		t.Fatalf("what came back is not sealed by the key chosen: %+v", report)
	}
	journal := b.app.Journal()
	if len(journal) != 1 || journal[0].Requester != ojoor || journal[0].Person != "Amine Benali" || journal[0].KID != b.key.KID {
		t.Fatalf("journal: %+v", journal)
	}
	// the reference tool accepts it, when it is at hand
	cli := filepath.Join("..", "..", "..", "algeria-open-standard", "impl", "js", "src", "cli.mjs")
	if _, err := os.Stat(cli); err == nil {
		if _, err := exec.LookPath("node"); err == nil {
			file := filepath.Join(t.TempDir(), "sealed.hr")
			_ = os.WriteFile(file, sealed, 0o600)
			if out, err := exec.Command("node", cli, "verify", file, "--trust", filepath.Join("..", "aos", "testdata", "trust.json")).CombinedOutput(); err != nil {
				t.Fatalf("the reference refused the file: %v\n%s", err, out)
			}
		}
	}
}

func TestARefusalAndAFileThatCannotBeSealed(t *testing.T) {
	b := start(t)
	b.allow()
	_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
	id := field(t, body, "id")
	if err := b.app.Deny(id); err != nil {
		t.Fatal(err)
	}
	if _, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); field(t, body, "status") != "denied" {
		t.Fatalf("state after a refusal: %s", body)
	}
	if res, _ := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor}); res.StatusCode != http.StatusConflict {
		t.Fatalf("a refused request gave a file: %d", res.StatusCode)
	}
	// already sealed: said at once, the person is not asked
	already, _ := os.ReadFile(filepath.Join("..", "aos", "testdata", "amine-benali-2026.hr"))
	res, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: already})
	if res.StatusCode != http.StatusUnprocessableEntity || field(t, body, "reason") != "sealed" {
		t.Fatalf("a sealed file: %d %s", res.StatusCode, body)
	}
	res, body = b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: []byte("not a file")})
	if res.StatusCode != http.StatusUnprocessableEntity || field(t, body, "reason") != "invalid" {
		t.Fatalf("anything at all: %d %s", res.StatusCode, body)
	}
	if len(b.app.Requests()) != 0 || len(b.app.Journal()) != 0 {
		t.Fatal("the person was asked about what cannot be sealed")
	}
}

func TestSoftwarePairsWithTheCodeOfTheWindow(t *testing.T) {
	b := start(t)
	pair := func(code string, origin string) (*http.Response, []byte) {
		body, _ := json.Marshal(map[string]string{"name": "Payroll desktop", "code": code})
		return b.do(call{method: "POST", path: "/v1/pair", body: body, origin: origin})
	}
	// without a token, software is nobody
	if res, _ := b.do(call{method: "POST", path: "/v1/seals", body: unsealed(t)}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("software without a token asked for a seal: %d", res.StatusCode)
	}
	if res, _ := pair("00000000", ""); res.StatusCode != http.StatusForbidden {
		t.Fatalf("paired without a code shown: %d", res.StatusCode)
	}
	code, _ := b.app.StartPairing()
	// a page cannot pair, even with the right code
	if res, _ := pair(code, ojoor); res.StatusCode != http.StatusForbidden {
		t.Fatalf("a page paired with a code: %d", res.StatusCode)
	}
	// three wrong codes end the pairing: the right one is then refused too
	for i := 0; i < 3; i++ {
		pair("99999999", "")
	}
	if res, _ := pair(code, ""); res.StatusCode != http.StatusForbidden {
		t.Fatal("the code survived three wrong tries")
	}
	code, _ = b.app.StartPairing()
	res, body := pair(code, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("pairing: %d %s", res.StatusCode, body)
	}
	tok := field(t, body, "token")
	if res, _ := pair(code, ""); res.StatusCode != http.StatusForbidden {
		t.Fatal("a code was used twice")
	}
	res, body = b.do(call{method: "POST", path: "/v1/seals", token: tok, body: unsealed(t)})
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("paired software asked for a seal: %d %s", res.StatusCode, body)
	}
	id := field(t, body, "id")
	if waiting := b.app.Requests(); len(waiting) != 1 || waiting[0].Requester != "Payroll desktop" || waiting[0].From != "software" {
		t.Fatalf("what the person sees: %+v", waiting)
	}
	if _, err := b.app.Approve(id, b.key.KID); err != nil {
		t.Fatal(err)
	}
	if res, _ := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", token: tok}); res.StatusCode != http.StatusOK {
		t.Fatalf("the sealed file for paired software: %d", res.StatusCode)
	}
	// forgotten in the settings: the token opens nothing more
	for _, r := range b.app.Settings().Requesters {
		_ = b.app.Forget(r.ID)
	}
	if res, _ := b.do(call{method: "POST", path: "/v1/seals", token: tok, body: unsealed(t)}); res.StatusCode != http.StatusForbidden {
		t.Fatal("a forgotten token still asks for seals")
	}
	// the token is not kept: only its digest is
	settings, err := os.ReadFile(filepath.Join(b.dir, "settings.json"))
	if err != nil || bytes.Contains(settings, []byte(tok)) {
		t.Fatal("the token is written in the settings")
	}
}

func TestNoAnswerEverHoldsAPrivateKey(t *testing.T) {
	b := start(t)
	b.allow()
	_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
	id := field(t, body, "id")
	_, _ = b.app.Approve(id, b.key.KID)
	for _, path := range []string{"/v1/status", "/v1/seals/" + id, "/v1/seals/" + id + "/file", "/v1/seals/unknown", "/v1/access/unknown", "/v1/keys", "/v1/keys/" + b.key.KID} {
		b.do(call{method: "GET", path: path, origin: ojoor})
	}
	for _, body := range b.bodies {
		if bytes.Contains(body, []byte(b.seed)) || bytes.Contains(body, []byte(`"d":`)) {
			t.Fatalf("an answer holds a private key: %.200s", body)
		}
	}
	// and the sealed file carries the public key only
	_, sealed := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor})
	entries, err := aos.ReadZip(sealed, aos.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if bytes.Contains(e.Data, []byte(b.seed)) {
			t.Fatalf("%s holds the private key", e.Name)
		}
	}
}
