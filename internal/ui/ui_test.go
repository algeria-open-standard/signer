package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/algeria-open-standard/signer/internal/core"
)

// The window opens on reading whatever the state of the keystore. These tests
// hold what that asks of the routes: reading needs nothing and leaves nothing,
// and what a keystore protects is refused while it is locked or was never made.

const passphrase = "a sentence only a test would write"

type window struct {
	t    *testing.T
	h    http.Handler
	app  *core.App
	data string
}

func open(t *testing.T) *window {
	t.Helper()
	// a folder that does not exist yet, as on the first day
	dir := filepath.Join(t.TempDir(), "AOS Signer")
	app, err := core.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &window{t: t, h: (&Handler{App: app}).Routes(), app: app, data: dir}
}

func (w *window) call(method, path string, body any) (int, map[string]any) {
	w.t.Helper()
	var sent []byte
	switch b := body.(type) {
	case nil:
	case []byte:
		sent = b
	default:
		sent, _ = json.Marshal(b)
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(sent)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (w *window) want(status int, method, path string, body any) map[string]any {
	w.t.Helper()
	got, out := w.call(method, path, body)
	if got != status {
		w.t.Fatalf("%s %s: status %d, wanted %d (%v)", method, path, got, status, out)
	}
	return out
}

func example(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "aos", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReadingOnTheFirstDayLeavesNothingOnDisk(t *testing.T) {
	w := open(t)
	state := w.want(200, "GET", "/ui/state", nil)
	if state["exists"] != false || state["unlocked"] != false {
		t.Fatalf("the first day has no keystore: %v", state)
	}
	// a file is read, a copy of it is prepared, and both are let go
	in := w.want(200, "POST", "/ui/files?name=file.hr", example(t, "amine-benali-2032-by-month.hr"))
	report := in["report"].(map[string]any)
	if report["valid"] != true || report["sealed"] != "all" {
		t.Fatalf("the example is read as it is without a keystore: %v", report)
	}
	if in["hr"] == nil {
		t.Fatal("what the employee file holds is shown without a keystore")
	}
	id := in["id"].(string)
	drop := []map[string]any{{"sequence": 1, "path": "parts/leave.json"}}
	w.want(200, "POST", "/ui/files/"+id+"/share", map[string]any{"drop": drop})
	w.want(200, "POST", "/ui/files/"+id+"/close", nil)
	if _, err := os.Stat(w.data); !os.IsNotExist(err) {
		entries, _ := os.ReadDir(w.data)
		t.Fatalf("reading made %s (%d entries): nothing is kept until there is something to keep", w.data, len(entries))
	}
}

func TestWithoutAKeystoreNothingOfTheKeysAnswers(t *testing.T) {
	w := open(t)
	for _, c := range [][2]string{{"GET", "/ui/journal"}, {"POST", "/ui/pairing"}, {"POST", "/ui/requesters/x/forget"}} {
		if got, out := w.call(c[0], c[1], nil); got != http.StatusLocked {
			t.Errorf("%s %s without a keystore: %d %v, wanted locked", c[0], c[1], got, out)
		}
	}
	// the language is the reader's to choose, and is the first thing kept
	w.want(200, "PUT", "/ui/settings", map[string]any{"lang": "ar", "lockMinutes": 10, "api": true})
	if w.app.Settings().Lang != "ar" {
		t.Fatal("the language is kept without a keystore")
	}
}

func TestALockedKeystoreReadsAndChangesNothing(t *testing.T) {
	w := open(t)
	w.want(200, "POST", "/ui/create", map[string]any{"passphrase": passphrase})
	before := w.app.Settings()
	w.want(200, "POST", "/ui/lock", nil)

	// reading goes on
	in := w.want(200, "POST", "/ui/files?name=file.hr", example(t, "amine-benali-2026.hr"))
	if in["report"].(map[string]any)["valid"] != true {
		t.Fatal("a locked keystore still reads a file")
	}
	// what the holder of the keys settled is not changed, nor shown
	refused := []struct {
		method, path string
		body         any
	}{
		{"GET", "/ui/journal", nil},
		{"POST", "/ui/pairing", nil},
		{"POST", "/ui/requesters/x/forget", nil},
		{"DELETE", "/ui/directory", nil},
		{"PUT", "/ui/directory", map[string]any{"address": "https://directory.example", "jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "Q--QWTCb3mAy1ytNvhXKvLjcrLL2EincC4L4mzliMHc"}}},
		{"POST", "/ui/directory/keys/x/forget", nil},
		{"PUT", "/ui/settings", map[string]any{"lang": before.Lang, "lockMinutes": 60, "api": before.API}},
		{"PUT", "/ui/settings", map[string]any{"lang": before.Lang, "lockMinutes": before.LockMinutes, "api": !before.API}},
		{"POST", "/ui/backup", nil},
	}
	for _, c := range refused {
		if got, out := w.call(c.method, c.path, c.body); got != http.StatusLocked {
			t.Errorf("%s %s while locked: %d %v, wanted locked", c.method, c.path, got, out)
		}
	}
	// nothing is sealed: the file that asks for a seal is read, and stays as it was
	open := w.want(200, "POST", "/ui/files?name=file.hr", example(t, "amine-benali-2026-unsealed.hr"))
	if got, _ := w.call("POST", "/ui/files/"+open["id"].(string)+"/seal", map[string]any{"kid": "x"}); got == 200 {
		t.Error("a locked keystore sealed a file")
	}
	after := w.app.Settings()
	if after.LockMinutes != before.LockMinutes || after.API != before.API || after.Directory != before.Directory {
		t.Fatalf("settings changed while locked: %+v", after)
	}
	// the language alone may change
	w.want(200, "PUT", "/ui/settings", map[string]any{"lang": "ar", "lockMinutes": before.LockMinutes, "api": before.API})

	// and the passphrase opens it all again
	w.want(200, "POST", "/ui/unlock", map[string]any{"passphrase": passphrase})
	w.want(200, "GET", "/ui/keys", nil)
	if got, _ := w.call("GET", "/ui/journal", nil); got != 200 {
		t.Fatalf("the journal answers once unlocked: %d", got)
	}
}
