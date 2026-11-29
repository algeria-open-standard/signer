package keystore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/algeria-open-standard/signer/internal/aos"
)

const pass = "a passphrase long enough"

var holder = aos.Party{Name: "SARL Atlas Conseil", Country: "DZ", Identifiers: []aos.Identifier{{Scheme: "dz:nif", Value: "000016000000001"}}}

func made(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(pass); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestAKeystoreIsMadeLockedAndOpened(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	if s.Exists() || s.Unlocked() {
		t.Fatal("a keystore that was never made exists")
	}
	if err := s.Create("short"); !errors.Is(err, ErrShort) {
		t.Fatalf("a short passphrase was taken: %v", err)
	}
	if err := s.Create(pass); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(pass); !errors.Is(err, ErrExists) {
		t.Fatalf("a second keystore was made over the first: %v", err)
	}
	key, err := s.Generate("Seal 2027", holder)
	if err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if _, err := s.Generate("x", holder); !errors.Is(err, ErrLocked) {
		t.Fatalf("a locked store made a key: %v", err)
	}
	if err := s.Use(key.KID, false, func([]byte) error { return nil }); !errors.Is(err, ErrLocked) {
		t.Fatalf("a locked store gave a key: %v", err)
	}
	// the list of keys shows while the store is locked: it is public
	if keys := s.Keys(); len(keys) != 1 || keys[0].KID != key.KID {
		t.Fatalf("keys of a locked store: %+v", keys)
	}
	// read again from the disk, as at the next start
	again, err := Open(dir)
	if err != nil || !again.Exists() || again.Unlocked() {
		t.Fatalf("reopened: %v", err)
	}
	if err := again.Unlock("not the passphrase"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("a wrong passphrase opened the store: %v", err)
	}
	if err := again.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := again.Use(key.KID, false, func(seed []byte) error {
		jwk, _ := aos.PublicOfSeed(seed)
		if jwk.X != key.JWK.X {
			t.Fatal("the seed is not the one of the key")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestNoPrivateKeyIsWrittenInClear(t *testing.T) {
	s, dir := made(t)
	key, _ := s.Generate("Seal", holder)
	var seed []byte
	_ = s.Use(key.KID, false, func(b []byte) error { seed = append([]byte{}, b...); return nil })
	for _, name := range []string{"keystore.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, seed) || bytes.Contains(data, []byte(b64.EncodeToString(seed))) || bytes.Contains(data, []byte(pass)) || bytes.Contains(data, []byte(`"d"`)) {
			t.Fatalf("%s holds a private key or the passphrase", name)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("unexpected files beside the keystore: %v", entries)
	}
}

func TestAKeyOfTheReferenceToolIsBroughtIn(t *testing.T) {
	s, _ := made(t)
	file, err := os.ReadFile(filepath.Join("..", "aos", "testdata", "keys", "atlas-conseil.test-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.Import(file, "Atlas", holder)
	if err != nil {
		t.Fatal(err)
	}
	if key.KID != "4qe6Wy0zTEqxNYqpYDzp98xeRibXYfR_NvdCpnbyVHI" || !key.Imported {
		t.Fatalf("imported key: %+v", key)
	}
	if _, err := s.Import(file, "again", holder); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("the same key came in twice: %v", err)
	}
	for _, bad := range []string{`{}`, `not json`, `{"kty":"OKP","crv":"Ed25519","x":"LcPhd92nFUPwgoNA2h1ob4OTczxJ3jZ32jnrrRQIy7E"}`, `{"kty":"OKP","crv":"Ed25519","d":"AAAA"}`, `{"kty":"OKP","crv":"Ed25519","x":"AAAA","d":"F0d_10zYXE3y_R7hZIbLykewRSE9tgAr3BvpXH3GXgI"}`} {
		if _, err := s.Import([]byte(bad), "bad", holder); !errors.Is(err, ErrNotAKey) {
			t.Fatalf("%s was taken as a private key: %v", bad, err)
		}
	}
}

func TestAReplacedKeySealsNothingMore(t *testing.T) {
	s, _ := made(t)
	key, _ := s.Generate("Seal", holder)
	if err := s.Replace(key.KID); err != nil {
		t.Fatal(err)
	}
	if err := s.Use(key.KID, false, func([]byte) error { return nil }); !errors.Is(err, ErrReplaced) {
		t.Fatalf("a replaced key was given to seal: %v", err)
	}
	if err := s.Use(key.KID, true, func([]byte) error { return nil }); err != nil {
		t.Fatalf("a replaced key cannot answer a proof: %v", err)
	}
	if got, _ := s.Key(key.KID); got.ReplacedAt == "" {
		t.Fatal("the key is not marked")
	}
}

func TestAForgottenPassphraseSetsTheKeystoreAside(t *testing.T) {
	none, _ := Open(t.TempDir())
	if _, err := none.SetAside(); !errors.Is(err, ErrNone) {
		t.Fatalf("a keystore that was never made was set aside: %v", err)
	}
	s, dir := made(t)
	key, _ := s.Generate("Seal", holder)
	s.Lock()
	// no passphrase is asked: it is the one thing the person no longer has
	first, err := s.SetAside()
	if err != nil {
		t.Fatal(err)
	}
	if s.Exists() || s.Unlocked() || len(s.Keys()) != 0 {
		t.Fatal("the store is not as on the first day")
	}
	if _, err := os.Stat(filepath.Join(dir, "keystore.json")); !os.IsNotExist(err) {
		t.Fatalf("the keystore is still in place: %v", err)
	}
	if again, _ := Open(dir); again.Exists() {
		t.Fatal("the file set aside is read as the keystore at the next start")
	}
	// a new keystore is made in its place, and set aside in turn: the first file is not written over
	if err := s.Create("another passphrase, also forgotten"); err != nil {
		t.Fatal(err)
	}
	second, err := s.SetAside()
	if err != nil || second == first {
		t.Fatalf("set aside twice: %q then %q, %v", first, second, err)
	}
	kept, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	// the passphrase comes back: the file set aside is restored like a backup
	if err := s.Create("the passphrase of the new keystore"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Restore(kept, "not the passphrase"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("the file set aside opened under a wrong passphrase: %v", err)
	}
	if added, err := s.Restore(kept, pass); err != nil || added != 1 {
		t.Fatalf("restore of the file set aside: %d %v", added, err)
	}
	if err := s.Use(key.KID, false, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestAKeystoreTakenFromTheDiskIsStillSetAside(t *testing.T) {
	s, dir := made(t)
	key, _ := s.Generate("Seal", holder)
	if err := os.Remove(filepath.Join(dir, "keystore.json")); err != nil {
		t.Fatal(err)
	}
	aside, err := s.SetAside()
	if err != nil {
		t.Fatal(err)
	}
	kept, err := os.ReadFile(aside)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := Open(t.TempDir())
	_ = other.Create("the passphrase of the other one")
	if added, err := other.Restore(kept, pass); err != nil || added != 1 {
		t.Fatalf("restore of what was in memory: %d %v", added, err)
	}
	if _, found := other.Key(key.KID); !found {
		t.Fatal("the key did not come back")
	}
}

func TestBackupRestoreAndANewPassphrase(t *testing.T) {
	s, _ := made(t)
	one, _ := s.Generate("One", holder)
	two, _ := s.Generate("Two", holder)
	backup, err := s.Backup()
	if err != nil {
		t.Fatal(err)
	}
	// another computer, another passphrase
	other, _ := Open(t.TempDir())
	_ = other.Create("the passphrase of the other one")
	if _, err := other.Restore(backup, "wrong passphrase!"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("a backup opened under a wrong passphrase: %v", err)
	}
	if _, err := other.Restore([]byte(`{"kind":"something else"}`), pass); !errors.Is(err, ErrNotBackup) {
		t.Fatalf("anything was taken as a backup: %v", err)
	}
	added, err := other.Restore(backup, pass)
	if err != nil || added != 2 {
		t.Fatalf("restore: %d %v", added, err)
	}
	if added, _ := other.Restore(backup, pass); added != 0 {
		t.Fatal("the same keys came in twice")
	}
	for _, kid := range []string{one.KID, two.KID} {
		if err := other.Use(kid, false, func(seed []byte) error {
			jwk, _ := aos.PublicOfSeed(seed)
			if id, _ := aos.KeyID(jwk); id != kid {
				t.Fatal("a restored key is not itself")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// a new passphrase: the old one opens nothing, the keys are the same
	if err := s.ChangePassphrase("wrong passphrase!", "the new passphrase"); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("the passphrase changed without the current one: %v", err)
	}
	if err := s.ChangePassphrase(pass, "the new passphrase"); err != nil {
		t.Fatal(err)
	}
	s.Lock()
	if err := s.Unlock(pass); !errors.Is(err, ErrPassphrase) {
		t.Fatal("the old passphrase still opens the store")
	}
	if err := s.Unlock("the new passphrase"); err != nil {
		t.Fatal(err)
	}
	if err := s.Use(one.KID, false, func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
