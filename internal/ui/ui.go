// Package ui is what the window asks of the application: a small JSON
// interface under /ui/, served by the asset server of the window itself. It is
// not on the network: only the page of the window reaches it.
package ui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/core"
	"github.com/algeria-open-standard/signer/internal/keystore"
)

// Native is what only a desktop window can do. It is nil when the interface
// is served to a plain browser, in development: the page then uses the
// browser's own file field and download.
type Native interface {
	// PickFile asks for a file to open; an empty path means the person cancelled.
	PickFile() (path string, err error)
	// SaveFile asks where to save, then writes; false means the person cancelled.
	SaveFile(suggested string, data []byte) (saved bool, err error)
}

// Handler serves /ui/.
type Handler struct {
	App    *core.App
	Native Native
	// APIRunning says whether the local API listens; APISync makes it follow the settings.
	APIRunning func() bool
	APISync    func() error
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var codes = []struct {
	err    error
	status int
	code   string
}{
	{keystore.ErrLocked, http.StatusLocked, "locked"},
	{keystore.ErrPassphrase, http.StatusForbidden, "passphrase"},
	{keystore.ErrShort, http.StatusBadRequest, "short"},
	{keystore.ErrExists, http.StatusConflict, "exists"},
	{keystore.ErrNone, http.StatusConflict, "none"},
	{keystore.ErrNotFound, http.StatusNotFound, "not_found"},
	{keystore.ErrDuplicate, http.StatusConflict, "duplicate"},
	{keystore.ErrNotAKey, http.StatusBadRequest, "not_a_key"},
	{keystore.ErrReplaced, http.StatusConflict, "replaced"},
	{keystore.ErrNotBackup, http.StatusBadRequest, "not_backup"},
	{core.ErrNoFile, http.StatusNotFound, "no_file"},
	{core.ErrTooLarge, http.StatusRequestEntityTooLarge, "too_large"},
	{core.ErrCannotSeal, http.StatusConflict, "cannot_seal"},
	{core.ErrCannotShare, http.StatusConflict, "cannot_share"},
	{core.ErrOtherHolder, http.StatusConflict, "other_holder"},
	{core.ErrNoRequest, http.StatusNotFound, "no_request"},
	{core.ErrChallenge, http.StatusBadRequest, "challenge"},
	{core.ErrOtherKey, http.StatusConflict, "other_key"},
	{core.ErrExpired, http.StatusConflict, "expired"},
	{core.ErrDirectoryAddress, http.StatusBadRequest, "directory"},
	{core.ErrDirectoryDown, http.StatusBadGateway, "directory_down"},
	{core.ErrNoDirectory, http.StatusConflict, "no_directory"},
	{core.ErrNothingToWitness, http.StatusConflict, "nothing_to_witness"},
}

func fail(w http.ResponseWriter, err error) {
	for _, c := range codes {
		if errors.Is(err, c.err) {
			reply(w, c.status, map[string]string{"error": c.code})
			return
		}
	}
	if aos.IsContainerError(err) {
		reply(w, http.StatusConflict, map[string]string{"error": "cannot_seal"})
		return
	}
	reply(w, http.StatusBadRequest, map[string]string{"error": "invalid"})
}

func read(r *http.Request, into any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(into)
}

type keyBody struct {
	Name   string    `json:"name"`
	Holder aos.Party `json:"holder"`
	Key    string    `json:"key"`
}

func (b keyBody) holder() aos.Party {
	h := b.Holder
	if h.Country == "" {
		h.Country = "DZ"
	}
	kept := []aos.Identifier{}
	for _, id := range h.Identifiers {
		if id.Scheme != "" && id.Value != "" {
			kept = append(kept, id)
		}
	}
	h.Identifiers = kept
	return h
}

// Routes gives the handler of /ui/.
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	a := h.App
	ok := func(w http.ResponseWriter) { reply(w, http.StatusOK, map[string]bool{"ok": true}) }
	done := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, http.StatusOK, v)
	}
	// The window is open on reading whatever the state of the keystore, so what
	// the keystore protects is refused here and not only hidden there.
	// closed: a keystore exists and is locked. Whoever sits at the computer then
	// reads files, and changes nothing of what the holder of the keys settled.
	closed := func(w http.ResponseWriter) bool {
		if a.Store.Exists() && !a.Store.Unlocked() {
			fail(w, keystore.ErrLocked)
			return true
		}
		return false
	}
	// noKeys: the keystore is not open, or was never made.
	noKeys := func(w http.ResponseWriter) bool {
		if !a.Store.Unlocked() {
			fail(w, keystore.ErrLocked)
			return true
		}
		return false
	}

	mux.HandleFunc("GET /ui/state", func(w http.ResponseWriter, r *http.Request) {
		a.Tick()
		reply(w, http.StatusOK, map[string]any{
			"version": core.Version, "exists": a.Store.Exists(), "unlocked": a.Store.Unlocked(), "native": h.Native != nil,
			"settings": a.Settings(), "requests": a.Requests(), "port": core.Port, "apiRunning": h.APIRunning != nil && h.APIRunning(),
			"minPassphrase": keystore.MinPassphrase,
			// moves each time the open files were put down, by the lock or because nobody was there
			"closed": a.Closed(),
		})
	})
	mux.HandleFunc("POST /ui/touch", func(w http.ResponseWriter, r *http.Request) { ok(w) })

	// ---- the keystore
	mux.HandleFunc("POST /ui/create", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Passphrase string }
		_ = read(r, &b)
		if err := a.Store.Create(b.Passphrase); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/unlock", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Passphrase string }
		_ = read(r, &b)
		if err := a.Store.Unlock(b.Passphrase); err != nil {
			// a wrong passphrase costs a moment, on top of the work of the derivation
			time.Sleep(400 * time.Millisecond)
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/lock", func(w http.ResponseWriter, r *http.Request) {
		a.Lock()
		ok(w)
	})
	// The way out of a forgotten passphrase: the keystore is set aside, not
	// destroyed, and the window is as on the first day. It asks for no
	// passphrase, since there is none to give. The settings and the journal
	// stay where they are, and answer again to whoever makes the next keystore.
	mux.HandleFunc("POST /ui/set-aside", func(w http.ResponseWriter, r *http.Request) {
		path, err := a.Store.SetAside()
		done(w, map[string]string{"path": path}, err)
	})
	mux.HandleFunc("POST /ui/passphrase", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Current, Next string }
		_ = read(r, &b)
		if err := a.Store.ChangePassphrase(b.Current, b.Next); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/backup", func(w http.ResponseWriter, r *http.Request) {
		data, err := a.Store.Backup()
		if err != nil {
			fail(w, err)
			return
		}
		if h.Native == nil {
			reply(w, http.StatusOK, map[string]any{"saved": false, "content": string(data), "name": "aos-signer-keys.backup.json"})
			return
		}
		saved, err := h.Native.SaveFile("aos-signer-keys.backup.json", data)
		done(w, map[string]bool{"saved": saved}, err)
	})
	mux.HandleFunc("POST /ui/restore", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Passphrase, Backup string }
		_ = read(r, &b)
		added, err := a.Store.Restore([]byte(b.Backup), b.Passphrase)
		done(w, map[string]int{"added": added}, err)
	})

	// ---- keys
	mux.HandleFunc("GET /ui/keys", func(w http.ResponseWriter, r *http.Request) { reply(w, http.StatusOK, a.Store.Keys()) })
	mux.HandleFunc("POST /ui/keys", func(w http.ResponseWriter, r *http.Request) {
		var b keyBody
		_ = read(r, &b)
		key, err := a.Store.Generate(b.Name, b.holder())
		done(w, key, err)
	})
	mux.HandleFunc("POST /ui/keys/import", func(w http.ResponseWriter, r *http.Request) {
		var b keyBody
		_ = read(r, &b)
		key, err := a.Store.Import([]byte(b.Key), b.Name, b.holder())
		done(w, key, err)
	})
	mux.HandleFunc("POST /ui/keys/{kid}", func(w http.ResponseWriter, r *http.Request) {
		var b keyBody
		_ = read(r, &b)
		if err := a.Store.Rename(r.PathValue("kid"), b.Name, b.holder()); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/keys/{kid}/replace", func(w http.ResponseWriter, r *http.Request) {
		if err := a.Store.Replace(r.PathValue("kid")); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("GET /ui/keys/{kid}/public", func(w http.ResponseWriter, r *http.Request) {
		data, err := a.PublicFile(r.PathValue("kid"))
		done(w, map[string]string{"content": string(data), "name": "key.pub.json"}, err)
	})
	mux.HandleFunc("POST /ui/keys/{kid}/save-public", func(w http.ResponseWriter, r *http.Request) {
		data, err := a.PublicFile(r.PathValue("kid"))
		if err != nil {
			fail(w, err)
			return
		}
		if h.Native == nil {
			reply(w, http.StatusOK, map[string]any{"saved": false, "content": string(data), "name": "key.pub.json"})
			return
		}
		saved, err := h.Native.SaveFile("key.pub.json", data)
		done(w, map[string]bool{"saved": saved}, err)
	})

	// ---- proof
	mux.HandleFunc("POST /ui/challenge", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Text string }
		_ = read(r, &b)
		c, err := a.ReadChallenge(b.Text)
		done(w, c, err)
	})
	mux.HandleFunc("POST /ui/prove", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Text string }
		_ = read(r, &b)
		proof, err := a.Prove(b.Text)
		done(w, map[string]string{"proof": proof}, err)
	})

	// ---- files
	mux.HandleFunc("POST /ui/files", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, core.MaxFile))
		if err != nil {
			fail(w, core.ErrTooLarge)
			return
		}
		name, _ := url.QueryUnescape(r.URL.Query().Get("name"))
		in, err := a.Open(name, data)
		done(w, in, err)
	})
	mux.HandleFunc("POST /ui/pick", func(w http.ResponseWriter, r *http.Request) {
		if h.Native == nil {
			reply(w, http.StatusNotImplemented, map[string]string{"error": "no_native"})
			return
		}
		path, err := h.Native.PickFile()
		if err != nil || path == "" {
			reply(w, http.StatusOK, map[string]bool{"cancelled": true})
			return
		}
		if info, err := os.Stat(path); err != nil || info.Size() > core.MaxFile {
			fail(w, core.ErrTooLarge)
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			fail(w, err)
			return
		}
		in, err := a.Open(filepath.Base(path), data)
		done(w, in, err)
	})
	mux.HandleFunc("GET /ui/files/{id}", func(w http.ResponseWriter, r *http.Request) {
		in, err := a.Inspection(r.PathValue("id"))
		done(w, in, err)
	})
	mux.HandleFunc("GET /ui/files/{id}/bytes", func(w http.ResponseWriter, r *http.Request) {
		name, data, err := a.Bytes(r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
		_, _ = w.Write(data)
	})
	mux.HandleFunc("POST /ui/files/{id}/seal", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Kid string }
		_ = read(r, &b)
		in, err := a.Seal(r.PathValue("id"), b.Kid, "")
		done(w, in, err)
	})
	// asks the directory to witness the seals of the file that a key of the store made and that bear no receipt
	mux.HandleFunc("POST /ui/files/{id}/witness", func(w http.ResponseWriter, r *http.Request) {
		in, err := a.WitnessFile(r.PathValue("id"))
		done(w, in, err)
	})
	// a copy to share: the parts named are withheld, the seals stay; no key is asked for and none is used
	mux.HandleFunc("POST /ui/files/{id}/share", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Drop []struct {
				Sequence int
				Path     string
			}
		}
		_ = read(r, &b)
		drop := []aos.Drop{}
		for _, d := range b.Drop {
			drop = append(drop, aos.Drop{Sequence: d.Sequence, Path: d.Path})
		}
		in, err := a.Share(r.PathValue("id"), drop)
		done(w, in, err)
	})
	mux.HandleFunc("POST /ui/files/{id}/save", func(w http.ResponseWriter, r *http.Request) {
		name, data, err := a.Bytes(r.PathValue("id"))
		if err != nil {
			fail(w, err)
			return
		}
		if h.Native == nil {
			reply(w, http.StatusNotImplemented, map[string]string{"error": "no_native"})
			return
		}
		saved, err := h.Native.SaveFile(name, data)
		done(w, map[string]bool{"saved": saved}, err)
	})
	mux.HandleFunc("POST /ui/files/{id}/close", func(w http.ResponseWriter, r *http.Request) {
		a.Close(r.PathValue("id"))
		ok(w)
	})

	// ---- journal, settings, requesters
	mux.HandleFunc("GET /ui/journal", func(w http.ResponseWriter, r *http.Request) {
		if noKeys(w) {
			return
		}
		reply(w, http.StatusOK, a.Journal())
	})
	mux.HandleFunc("PUT /ui/settings", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Lang        string
			LockMinutes int
			API         bool
		}
		_ = read(r, &b)
		// a locked keystore lets the language change, and nothing else
		if now := a.Settings(); a.Store.Exists() && !a.Store.Unlocked() {
			if b.LockMinutes != now.LockMinutes || b.API != now.API {
				fail(w, keystore.ErrLocked)
				return
			}
		}
		if err := a.SaveSettings(b.Lang, b.LockMinutes, b.API); err != nil {
			fail(w, err)
			return
		}
		if h.APISync != nil {
			if err := h.APISync(); err != nil {
				reply(w, http.StatusConflict, map[string]string{"error": "port"})
				return
			}
		}
		ok(w)
	})
	// ---- the directory: its key is looked at, confirmed by the person, then kept
	mux.HandleFunc("POST /ui/directory/look", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Address string }
		_ = read(r, &b)
		look, err := a.LookDirectory(b.Address)
		done(w, look, err)
	})
	mux.HandleFunc("PUT /ui/directory", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Address string
			JWK     aos.JWK
		}
		_ = read(r, &b)
		if closed(w) {
			return
		}
		if err := a.PinDirectory(b.Address, b.JWK); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("DELETE /ui/directory", func(w http.ResponseWriter, r *http.Request) {
		if closed(w) {
			return
		}
		if err := a.ClearDirectory(); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/directory/check", func(w http.ResponseWriter, r *http.Request) {
		state, kid := a.CheckDirectory()
		reply(w, http.StatusOK, map[string]string{"state": state, "kid": kid})
	})
	mux.HandleFunc("POST /ui/directory/keys/{kid}/forget", func(w http.ResponseWriter, r *http.Request) {
		if closed(w) {
			return
		}
		if err := a.ForgetDirectoryKey(r.PathValue("kid")); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/requests/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Kid string }
		_ = read(r, &b)
		in, err := a.Approve(r.PathValue("id"), b.Kid)
		done(w, map[string]any{"file": in}, err)
	})
	mux.HandleFunc("POST /ui/requests/{id}/deny", func(w http.ResponseWriter, r *http.Request) {
		if err := a.Deny(r.PathValue("id")); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/requesters/{id}/forget", func(w http.ResponseWriter, r *http.Request) {
		if noKeys(w) {
			return
		}
		if err := a.Forget(r.PathValue("id")); err != nil {
			fail(w, err)
			return
		}
		ok(w)
	})
	mux.HandleFunc("POST /ui/pairing", func(w http.ResponseWriter, r *http.Request) {
		if noKeys(w) {
			return
		}
		code, expires := a.StartPairing()
		reply(w, http.StatusOK, map[string]string{"code": code, "expires": expires.UTC().Format(time.RFC3339)})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// anything the person does keeps the store open; the page asking for the state does not
		if r.URL.Path != "/ui/state" {
			a.Touch()
		}
		mux.ServeHTTP(w, r)
	})
}
