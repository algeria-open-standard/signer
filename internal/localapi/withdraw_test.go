package localapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/core"
)

const third = "https://third.example"

// allowed makes another origin an allowed requester too.
func (b *bench) allowed(origin string) {
	b.t.Helper()
	_, body := b.do(call{method: "POST", path: "/v1/access", origin: origin})
	if _, err := b.app.Approve(field(b.t, body, "id"), ""); err != nil {
		b.t.Fatal(err)
	}
}

func object(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("not JSON: %s", body)
	}
	return m
}

func TestASealRequestIsWithdrawnByTheOneThatMadeIt(t *testing.T) {
	b := start(t)
	b.allow()
	b.allowed(third)
	_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
	id := field(t, body, "id")

	// nobody else withdraws it: neither an origin that is not allowed, nor another allowed one
	for _, origin := range []string{nobody, third} {
		if res, _ := b.do(call{method: "DELETE", path: "/v1/seals/" + id, origin: origin}); res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s withdrew the request of another: %d", origin, res.StatusCode)
		}
	}
	if res, _ := b.do(call{method: "DELETE", path: "/v1/seals/" + id, origin: third}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("another allowed origin learned the request exists: %d", res.StatusCode)
	}
	// like a POST, it needs the header a form cannot send
	if res, _ := b.do(call{method: "DELETE", path: "/v1/seals/" + id, origin: ojoor, bare: true}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a DELETE without the header was taken: %d", res.StatusCode)
	}
	if len(b.app.Requests()) != 1 {
		t.Fatal("the request left the window before its requester withdrew it")
	}

	res, body := b.do(call{method: "DELETE", path: "/v1/seals/" + id, origin: ojoor})
	if got := object(t, body); res.StatusCode != http.StatusOK || got["status"] != "withdrawn" || got["withdrawn"] != true {
		t.Fatalf("withdrawal: %d %s", res.StatusCode, body)
	}
	// it left the window at once, and can no longer be approved
	if len(b.app.Requests()) != 0 {
		t.Fatal("a withdrawn request still shows in the window")
	}
	if _, err := b.app.Approve(id, b.key.KID); err == nil {
		t.Fatal("a withdrawn request was approved")
	}
	if len(b.app.Journal()) != 0 {
		t.Fatal("a seal was set for a withdrawn request")
	}
	if _, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); field(t, body, "status") != "withdrawn" {
		t.Fatalf("state after the withdrawal: %s", body)
	}
	if res, _ := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor}); res.StatusCode != http.StatusConflict {
		t.Fatalf("a withdrawn request gave a file: %d", res.StatusCode)
	}
	// once more: nothing changes, and it is said
	res, body = b.do(call{method: "DELETE", path: "/v1/seals/" + id, origin: ojoor})
	if got := object(t, body); res.StatusCode != http.StatusOK || got["status"] != "withdrawn" || got["withdrawn"] != false {
		t.Fatalf("a second withdrawal: %d %s", res.StatusCode, body)
	}
}

func TestWithdrawingWhatWasAnsweredChangesNothing(t *testing.T) {
	b := start(t)
	b.allow()
	_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
	id := field(t, body, "id")
	if _, err := b.app.Approve(id, b.key.KID); err != nil {
		t.Fatal(err)
	}
	res, body := b.do(call{method: "DELETE", path: "/v1/seals/" + id, origin: ojoor})
	if got := object(t, body); res.StatusCode != http.StatusOK || got["status"] != "approved" || got["withdrawn"] != false {
		t.Fatalf("withdrawal after the approval: %d %s", res.StatusCode, body)
	}
	if res, _ := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor}); res.StatusCode != http.StatusOK {
		t.Fatalf("the sealed file was lost by a late withdrawal: %d", res.StatusCode)
	}
	// a refusal stays a refusal
	_, body = b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
	refused := field(t, body, "id")
	_ = b.app.Deny(refused)
	if _, body := b.do(call{method: "DELETE", path: "/v1/seals/" + refused, origin: ojoor}); object(t, body)["status"] != "denied" || object(t, body)["withdrawn"] != false {
		t.Fatalf("withdrawal after a refusal: %s", body)
	}
}

func TestAQuestionOfAccessIsWithdrawnByTheOriginThatAsked(t *testing.T) {
	b := start(t)
	_, body := b.do(call{method: "POST", path: "/v1/access", origin: nobody})
	id := field(t, body, "id")
	// the browser of an origin that is not allowed yet may send the DELETE
	res, _ := b.do(call{method: "OPTIONS", path: "/v1/access/" + id, origin: nobody, headers: map[string]string{"Access-Control-Request-Method": "DELETE"}})
	if res.StatusCode != http.StatusNoContent || !strings.Contains(res.Header.Get("Access-Control-Allow-Methods"), "DELETE") {
		t.Fatalf("preflight of the withdrawal: %d %v", res.StatusCode, res.Header)
	}
	if res, _ := b.do(call{method: "DELETE", path: "/v1/access/" + id, origin: third}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("another origin withdrew the question: %d", res.StatusCode)
	}
	if res, _ := b.do(call{method: "DELETE", path: "/v1/access/" + id}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("software without an origin withdrew the question: %d", res.StatusCode)
	}
	res, body = b.do(call{method: "DELETE", path: "/v1/access/" + id, origin: nobody})
	if got := object(t, body); res.StatusCode != http.StatusOK || got["status"] != "withdrawn" || got["withdrawn"] != true {
		t.Fatalf("withdrawal: %d %s", res.StatusCode, body)
	}
	if len(b.app.Requests()) != 0 {
		t.Fatal("a withdrawn question still shows in the window")
	}
	if _, err := b.app.Approve(id, ""); err == nil {
		t.Fatal("a withdrawn question was approved")
	}
	if _, body := b.do(call{method: "GET", path: "/v1/status", origin: nobody}); !strings.Contains(string(body), `"allowed":false`) {
		t.Fatalf("the origin was allowed all the same: %s", body)
	}
	// asking again is a new question
	if res, body := b.do(call{method: "POST", path: "/v1/access", origin: nobody}); res.StatusCode != http.StatusAccepted || field(t, body, "id") == id {
		t.Fatalf("asking again after a withdrawal: %d %s", res.StatusCode, body)
	}
}

func TestTheRequesterLearnsWhichKeySealedAndWhetherItIsTheIssuers(t *testing.T) {
	b := start(t)
	b.allow()
	other, err := os.ReadFile(filepath.Join("..", "aos", "testdata", "keys", "numidia-tech.test-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	numidia, err := b.app.Store.Import(other, "Numidia", aos.Party{Name: "EURL Numidia Tech", Country: "DZ", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000031000000002"}}})
	if err != nil {
		t.Fatal(err)
	}
	bare, err := os.ReadFile(filepath.Join("..", "aos", "testdata", "keys", "tassili-energie.test-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	nameless, err := b.app.Store.Import(bare, "No identifier", aos.Party{Name: "Somebody"})
	if err != nil {
		t.Fatal(err)
	}
	journalled := 0
	// the file names SARL Atlas Conseil as its issuer
	for _, c := range []struct{ kid, holder, issuer string }{
		{b.key.KID, "SARL Atlas Conseil", "same"},
		{nameless.KID, "Somebody", "unknown"},
	} {
		_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
		id := field(t, body, "id")
		if _, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); object(t, body)["seal"] != nil {
			t.Fatalf("a request that waits names a key: %s", body)
		}
		// the key of another company sets no seal: the request goes on waiting for a key that may
		if _, err := b.app.Approve(id, numidia.KID); !errors.Is(err, core.ErrOtherHolder) {
			t.Fatalf("the key of another company: %v", err)
		}
		if _, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); field(t, body, "status") != "pending" || len(b.app.Journal()) != journalled {
			t.Fatalf("after the key of another company: %s", body)
		}
		journalled++
		if _, err := b.app.Approve(id, c.kid); err != nil {
			t.Fatal(err)
		}
		_, body = b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor})
		seal, _ := object(t, body)["seal"].(map[string]any)
		if seal["kid"] != c.kid || seal["holder"] != c.holder || seal["issuer"] != c.issuer || len(seal) != 4 {
			t.Fatalf("sealed with %s: %s", c.holder, body)
		}
		// what it says is what the file says
		_, sealed := b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor})
		if report := aos.VerifyHR(sealed, aos.Trust{}); report.Segments[0].Seals[0].KeyID != c.kid {
			t.Fatalf("the answer names another key than the file: %s", body)
		}
	}
	for _, body := range b.bodies {
		if bytes.Contains(body, []byte(b.seed)) || bytes.Contains(body, []byte(`"d":`)) {
			t.Fatalf("an answer holds a private key: %.200s", body)
		}
	}
}

func TestAnUnknownRequestAndARestart(t *testing.T) {
	b := start(t)
	b.allow()
	for _, c := range []call{
		{method: "GET", path: "/v1/seals/unknown", origin: ojoor},
		{method: "GET", path: "/v1/seals/unknown/file", origin: ojoor},
		{method: "DELETE", path: "/v1/seals/unknown", origin: ojoor},
		{method: "GET", path: "/v1/access/unknown", origin: ojoor},
		{method: "DELETE", path: "/v1/access/unknown", origin: ojoor},
	} {
		if res, body := b.do(c); res.StatusCode != http.StatusNotFound || field(t, body, "error") != "not_found" {
			t.Fatalf("%s %s: %d %s", c.method, c.path, res.StatusCode, body)
		}
	}
	// requests live in memory: after a restart the origin is still allowed, and its request is unknown
	_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(t)})
	id := field(t, body, "id")
	again, err := core.New(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	b.app, b.api = again, (&Server{App: again, Port: 47615}).Handler()
	if _, body := b.do(call{method: "GET", path: "/v1/status", origin: ojoor}); !strings.Contains(string(body), `"allowed":true`) {
		t.Fatalf("the origin was forgotten by a restart: %s", body)
	}
	if res, body := b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor}); res.StatusCode != http.StatusNotFound || field(t, body, "error") != "not_found" {
		t.Fatalf("a request survived a restart: %d %s", res.StatusCode, body)
	}
}
