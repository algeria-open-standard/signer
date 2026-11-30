package localapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/algeria-open-standard/signer/internal/aos"
)

// What the approved answer says of the witnessing of the seal: whether the
// directory witnessed it, and when. The directory is stood in for here; the
// real HTTP exchange is tested with the core.

func directorySeed(t *testing.T) []byte {
	t.Helper()
	file, err := os.ReadFile(filepath.Join("..", "aos", "testdata", "keys", "aos-test-directory.test-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	var key struct{ D string }
	_ = json.Unmarshal(file, &key)
	seed, err := base64.RawURLEncoding.DecodeString(key.D)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func (b *bench) sealOnce() (answer map[string]any, sealed []byte) {
	b.t.Helper()
	_, body := b.do(call{method: "POST", path: "/v1/seals", origin: ojoor, body: unsealed(b.t)})
	id := field(b.t, body, "id")
	if _, err := b.app.Approve(id, b.key.KID); err != nil {
		b.t.Fatal(err)
	}
	_, body = b.do(call{method: "GET", path: "/v1/seals/" + id, origin: ojoor})
	answer, _ = object(b.t, body)["seal"].(map[string]any)
	_, sealed = b.do(call{method: "GET", path: "/v1/seals/" + id + "/file", origin: ojoor})
	return answer, sealed
}

func TestTheApprovedAnswerSaysWhetherTheSealWasWitnessed(t *testing.T) {
	b := start(t)
	b.allow()

	// no directory: sealed, and said not to be witnessed
	seal, sealed := b.sealOnce()
	witness, _ := seal["witness"].(map[string]any)
	if len(seal) != 4 || witness["status"] != "not-set" || len(witness) != 1 {
		t.Fatalf("no directory: %v", seal)
	}
	if r := aos.VerifyHR(sealed, aos.Trust{}); r.Sealed != "all" || r.Segments[0].Seals[0].Time.Status != "declared" {
		t.Fatalf("no directory: the file is not sealed with a declared date: %+v", r)
	}

	// a directory whose key the person confirmed, and which witnesses
	seed := directorySeed(t)
	jwk, _ := aos.PublicOfSeed(seed)
	kid, _ := aos.KeyID(jwk)
	const address = "https://directory.example"
	if err := b.app.PinDirectory(address, jwk); err != nil {
		t.Fatal(err)
	}
	sent := []string{}
	b.app.Ask = func(directory, request string) (string, string, error) {
		sent = append(sent, request)
		ask := aos.ReadWitnessRequest(request, directory)
		if ask.Code != "" || !ask.Holds(b.key.JWK) {
			t.Fatalf("the request to the directory: %+v", ask)
		}
		receipt, err := aos.MakeReceipt(aos.ReceiptClaim{Fingerprint: ask.Fingerprint, KID: ask.KID, WitnessedAt: "2027-03-01T09:30:00Z", Directory: directory, Log: aos.LogPlace{Seq: 12, Hash: ask.Fingerprint}}, seed)
		return receipt, "", err
	}
	seal, sealed = b.sealOnce()
	witness, _ = seal["witness"].(map[string]any)
	if witness["status"] != "witnessed" || witness["at"] != "2027-03-01T09:30:00Z" || witness["directory"] != "directory.example" || len(witness) != 3 {
		t.Fatalf("witnessed: %v", seal)
	}
	// what the answer says is what the file says, to a reader that believes that directory
	r := aos.VerifyHR(sealed, aos.Trust{Directories: []aos.Directory{{KID: kid, JWK: &jwk, Name: "directory.example"}}})
	if when := r.Segments[0].Seals[0].Time; !r.Valid || when.Status != "proven" || when.At != "2027-03-01T09:30:00Z" || when.Log.Seq != 12 {
		t.Fatalf("the file: %+v", r.Segments[0].Seals[0].Time)
	}
	if len(sent) != 1 || strings.ContainsAny(sent[0], " {}\n") || bytes.Contains([]byte(sent[0]), []byte("Nadir")) {
		t.Fatalf("what was sent to the directory: %q", sent)
	}

	// the directory refuses, then does not answer: sealed all the same, and the answer says why the date is not witnessed
	b.app.Ask = func(string, string) (string, string, error) { return "", "key_not_active", nil }
	seal, _ = b.sealOnce()
	witness, _ = seal["witness"].(map[string]any)
	if witness["status"] != "refused" || witness["code"] != "key_not_active" || witness["at"] != nil {
		t.Fatalf("refused: %v", seal)
	}
	b.app.Ask = func(string, string) (string, string, error) { return "", "", errors.New("down") }
	seal, sealed = b.sealOnce()
	witness, _ = seal["witness"].(map[string]any)
	if witness["status"] != "unreachable" || witness["at"] != nil {
		t.Fatalf("unreachable: %v", seal)
	}
	if r := aos.VerifyHR(sealed, aos.Trust{}); r.Sealed != "all" || !r.Valid {
		t.Fatalf("unreachable: the file is not sealed: %+v", r)
	}
	// a receipt of another seal is not kept
	b.app.Ask = func(directory, request string) (string, string, error) {
		ask := aos.ReadWitnessRequest(request, directory)
		receipt, err := aos.MakeReceipt(aos.ReceiptClaim{Fingerprint: "sha-256:" + strings.Repeat("0", 64), KID: ask.KID, WitnessedAt: "2027-03-01T09:30:00Z", Directory: directory, Log: aos.LogPlace{Seq: 13, Hash: ask.Fingerprint}}, seed)
		return receipt, "", err
	}
	seal, sealed = b.sealOnce()
	witness, _ = seal["witness"].(map[string]any)
	if witness["status"] != "invalid" || bytes.Contains(sealed, []byte("aosEvidence")) {
		t.Fatalf("the receipt of another seal: %v", seal)
	}
	if r := aos.VerifyHR(sealed, aos.Trust{}); !r.Valid || r.Segments[0].Seals[0].Time.Status != "declared" {
		t.Fatalf("the receipt of another seal was kept: %+v", r)
	}

	// no answer of the API holds a private key, a passphrase or a seed
	for _, body := range b.bodies {
		if bytes.Contains(body, []byte(b.seed)) || bytes.Contains(body, []byte(`"d":`)) {
			t.Fatalf("an answer holds a private key: %.200s", body)
		}
	}
}
