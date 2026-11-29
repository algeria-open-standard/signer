package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A file left alone is closed after the delay whatever the state of the keys:
// with no keystore, with a locked one, and with an open one (which locks).
func TestAFileLeftAloneIsClosedWhateverTheKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	app, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	away := func() {
		app.mu.Lock()
		app.active = time.Now().Add(-(defaultLockMin + 1) * time.Minute)
		app.mu.Unlock()
	}
	read := func() string {
		t.Helper()
		in, err := app.Open("file.hr", vector(t, "amine-benali-2026.hr"))
		if err != nil {
			t.Fatal(err)
		}
		return in.ID
	}
	there := func(id string) bool {
		_, err := app.Inspection(id)
		if err != nil && !errors.Is(err, ErrNoFile) {
			t.Fatal(err)
		}
		return err == nil
	}

	// ---- no keystore was ever made
	id := read()
	app.Tick()
	if !there(id) {
		t.Fatal("no keystore: the file was closed while the person was there")
	}
	before := app.Closed()
	away()
	app.Tick()
	if there(id) {
		t.Fatal("no keystore: the file stayed open after the delay")
	}
	if app.Closed() != before+1 {
		t.Fatalf("no keystore: the window is not told that the file was closed (%d, then %d)", before, app.Closed())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("no keystore: closing a file left alone wrote something on disk")
	}
	// nobody came back: it is done once, not at every look
	app.Tick()
	if app.Closed() != before+1 {
		t.Fatal("no keystore: the files were put down again though nobody had come back")
	}
	// someone comes back and opens a file: it is theirs to read
	app.Touch()
	id = read()
	app.Tick()
	if !there(id) {
		t.Fatal("no keystore: a file opened by whoever came back was closed at once")
	}

	// ---- a keystore, locked
	if err := app.Store.Create("a passphrase long enough"); err != nil {
		t.Fatal(err)
	}
	app.Lock()
	app.Touch()
	id = read()
	before = app.Closed()
	away()
	app.Tick()
	if there(id) || app.Closed() != before+1 {
		t.Fatalf("locked keystore: the file stayed open after the delay, or the window is not told (%v, %d then %d)", there(id), before, app.Closed())
	}
	if app.Store.Unlocked() {
		t.Fatal("locked keystore: closing a file opened the keys")
	}

	// ---- a keystore, open: the lock falls, and the file goes with it as before
	if err := app.Store.Unlock("a passphrase long enough"); err != nil {
		t.Fatal(err)
	}
	app.Touch()
	id = read()
	before = app.Closed()
	away()
	app.Tick()
	if app.Store.Unlocked() || there(id) || app.Closed() != before+1 {
		t.Fatalf("open keystore: after the delay the keys are locked and the file closed, once (%v, %v, %d then %d)", app.Store.Unlocked(), there(id), before, app.Closed())
	}
}
