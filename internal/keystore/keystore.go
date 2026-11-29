// Package keystore keeps the seal keys of a company on its own computer.
//
// The private half of a key (an Ed25519 seed) is never written as it is: it is
// encrypted with XChaCha20-Poly1305 under a key drawn from the passphrase by
// Argon2id (RFC 9106, second recommended setting: 3 passes, 64 MiB, 4 lanes).
// The public half, the name of the key and its holder are in clear: they are
// public, and the list of keys must show while the store is locked.
//
// The passphrase is never kept. The key drawn from it lives in memory while
// the store is unlocked and is wiped when it locks.
package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/algeria-open-standard/signer/internal/aos"
)

// The parameters of the key derivation, written in the file so that they can
// be raised later without breaking the stores that exist.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 4
	keyLength    = 32
	saltLength   = 16
	// MinPassphrase is the least a passphrase may be.
	MinPassphrase = 10
)

var b64 = base64.RawURLEncoding

// Errors a caller tells apart.
var (
	ErrLocked     = errors.New("locked")
	ErrPassphrase = errors.New("wrong passphrase")
	ErrShort      = errors.New("passphrase too short")
	ErrExists     = errors.New("a keystore already exists")
	ErrNone       = errors.New("no keystore yet")
	ErrNotFound   = errors.New("no such key")
	ErrDuplicate  = errors.New("this key is already in the keystore")
	ErrNotAKey    = errors.New("not an Ed25519 private key")
	ErrReplaced   = errors.New("this key was replaced")
	ErrNotBackup  = errors.New("not a backup of AOS Signer")
)

type kdf struct {
	Name    string `json:"name"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memoryKiB"`
	Threads uint8  `json:"threads"`
	Salt    string `json:"salt"`
}

// Key is what is known of a key without unlocking anything.
type Key struct {
	KID        string    `json:"kid"`
	Name       string    `json:"name"`
	JWK        aos.JWK   `json:"jwk"`
	Holder     aos.Party `json:"holder"`
	CreatedAt  string    `json:"createdAt"`
	ReplacedAt string    `json:"replacedAt,omitempty"`
	// Imported: the key was made elsewhere and brought in.
	Imported bool `json:"imported,omitempty"`
}

type entry struct {
	Key
	// Secret is the nonce and the ciphertext of the seed, bound to the key identifier.
	Secret string `json:"secret"`
}

type document struct {
	Kind    string  `json:"kind"`
	Version int     `json:"version"`
	KDF     kdf     `json:"kdf"`
	Cipher  string  `json:"cipher"`
	Check   string  `json:"check"`
	Keys    []entry `json:"keys"`
}

const (
	kind       = "aos-signer-keystore"
	cipherName = "xchacha20-poly1305"
	checkText  = "aos-signer"
)

// Store is the keystore of one user of one computer.
type Store struct {
	mu     sync.Mutex
	path   string
	doc    *document
	master []byte
}

// Open reads the keystore of a directory, or prepares an empty one there.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "keystore.json")}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	doc, err := parse(data)
	if err != nil {
		return nil, err
	}
	s.doc = doc
	return s, nil
}

func parse(data []byte) (*document, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil || doc.Kind != kind || doc.Version != 1 || doc.KDF.Name != "argon2id" || doc.Cipher != cipherName {
		return nil, ErrNotBackup
	}
	// a file that asks for absurd work is refused before any work is done
	if doc.KDF.Time == 0 || doc.KDF.Time > 16 || doc.KDF.Memory < 8*1024 || doc.KDF.Memory > 1024*1024 || doc.KDF.Threads == 0 || doc.KDF.Threads > 16 {
		return nil, ErrNotBackup
	}
	return &doc, nil
}

func derive(passphrase string, k kdf) ([]byte, error) {
	salt, err := b64.DecodeString(k.Salt)
	if err != nil || len(salt) < 8 {
		return nil, ErrNotBackup
	}
	return argon2.IDKey([]byte(passphrase), salt, k.Time, k.Memory, k.Threads, keyLength), nil
}

func encrypt(master, plain []byte, bound string) (string, error) {
	aead, err := chacha20poly1305.NewX(master)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return b64.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(bound))), nil
}

func decrypt(master []byte, text, bound string) ([]byte, error) {
	raw, err := b64.DecodeString(text)
	if err != nil {
		return nil, ErrPassphrase
	}
	aead, err := chacha20poly1305.NewX(master)
	if err != nil {
		return nil, err
	}
	if len(raw) < aead.NonceSize() {
		return nil, ErrPassphrase
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(bound))
	if err != nil {
		return nil, ErrPassphrase
	}
	return plain, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Exists says whether a keystore was created.
func (s *Store) Exists() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doc != nil
}

// Unlocked says whether the keys can be used now.
func (s *Store) Unlocked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.master != nil
}

// Create makes the keystore under a passphrase and leaves it unlocked.
func (s *Store) Create(passphrase string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc != nil {
		return ErrExists
	}
	if len([]rune(passphrase)) < MinPassphrase {
		return ErrShort
	}
	doc, master, err := fresh(passphrase)
	if err != nil {
		return err
	}
	s.doc, s.master = doc, master
	return s.save()
}

func fresh(passphrase string) (*document, []byte, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	doc := &document{Kind: kind, Version: 1, Cipher: cipherName, Keys: []entry{}, KDF: kdf{Name: "argon2id", Time: argonTime, Memory: argonMemory, Threads: argonThreads, Salt: b64.EncodeToString(salt)}}
	master, err := derive(passphrase, doc.KDF)
	if err != nil {
		return nil, nil, err
	}
	if doc.Check, err = encrypt(master, []byte(checkText), "check"); err != nil {
		return nil, nil, err
	}
	return doc, master, nil
}

// open draws the key of a document from a passphrase and checks it.
func open(doc *document, passphrase string) ([]byte, error) {
	master, err := derive(passphrase, doc.KDF)
	if err != nil {
		return nil, err
	}
	plain, err := decrypt(master, doc.Check, "check")
	if err != nil || subtle.ConstantTimeCompare(plain, []byte(checkText)) != 1 {
		wipe(master)
		return nil, ErrPassphrase
	}
	return master, nil
}

// Unlock opens the keystore with its passphrase.
func (s *Store) Unlock(passphrase string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return ErrNone
	}
	master, err := open(s.doc, passphrase)
	if err != nil {
		return err
	}
	wipe(s.master)
	s.master = master
	return nil
}

// Lock forgets the key drawn from the passphrase.
func (s *Store) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	wipe(s.master)
	s.master = nil
}

// SetAside puts the keystore away beside itself, under a name that says when,
// and leaves the store as on the first day. It is what is left to do when the
// passphrase is forgotten, so it asks for none.
//
// Nothing is destroyed: the file set aside is a backup like any other, and
// Restore brings its keys back if the passphrase it was made under is found
// again. It gives the path of that file.
func (s *Store) SetAside() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return "", ErrNone
	}
	stem := filepath.Join(filepath.Dir(s.path), "keystore.forgotten-"+time.Now().UTC().Format("20060102T150405Z"))
	aside := stem + ".json"
	// a file set aside earlier is never written over
	for n := 2; ; n++ {
		_, err := os.Lstat(aside)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return "", err
		}
		aside = stem + "-" + strconv.Itoa(n) + ".json"
	}
	err := os.Rename(s.path, aside)
	if errors.Is(err, os.ErrNotExist) {
		// the file was taken from the disk while the application ran: what is
		// in memory is then the only copy of the keys, and it is the one kept
		var data []byte
		if data, err = json.MarshalIndent(s.doc, "", "  "); err == nil {
			err = os.WriteFile(aside, append(data, '\n'), 0o600)
		}
	}
	if err != nil {
		return "", err
	}
	wipe(s.master)
	s.doc, s.master = nil, nil
	return aside, nil
}

// ChangePassphrase re-encrypts every key under a new passphrase.
func (s *Store) ChangePassphrase(current, next string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return ErrNone
	}
	if len([]rune(next)) < MinPassphrase {
		return ErrShort
	}
	old, err := open(s.doc, current)
	if err != nil {
		return err
	}
	defer wipe(old)
	doc, master, err := fresh(next)
	if err != nil {
		return err
	}
	for _, e := range s.doc.Keys {
		seed, err := decrypt(old, e.Secret, e.KID)
		if err != nil {
			return err
		}
		e.Secret, err = encrypt(master, seed, e.KID)
		wipe(seed)
		if err != nil {
			return err
		}
		doc.Keys = append(doc.Keys, e)
	}
	previous, held := s.doc, s.master
	s.doc, s.master = doc, master
	if err := s.save(); err != nil {
		s.doc, s.master = previous, held
		return err
	}
	wipe(held)
	return nil
}

// save writes the keystore beside itself, then puts it in place: a crash
// leaves the old file or the new one, never half of one.
func (s *Store) save() error {
	data, err := json.MarshalIndent(s.doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".new"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Keys lists the keys, the newest first. It needs no passphrase.
func (s *Store) Keys() []Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Key{}
	if s.doc == nil {
		return out
	}
	for i := len(s.doc.Keys) - 1; i >= 0; i-- {
		out = append(out, s.doc.Keys[i].Key)
	}
	return out
}

// Key gives one key by its identifier.
func (s *Store) Key(kid string) (Key, bool) {
	for _, k := range s.Keys() {
		if k.KID == kid {
			return k, true
		}
	}
	return Key{}, false
}

func (s *Store) add(seed []byte, name string, holder aos.Party, imported bool) (Key, error) {
	if s.master == nil {
		return Key{}, ErrLocked
	}
	jwk, err := aos.PublicOfSeed(seed)
	if err != nil {
		return Key{}, ErrNotAKey
	}
	kid, err := aos.KeyID(jwk)
	if err != nil {
		return Key{}, err
	}
	for _, e := range s.doc.Keys {
		if e.KID == kid {
			return Key{}, ErrDuplicate
		}
	}
	if holder.Identifiers == nil {
		holder.Identifiers = []aos.Identifier{}
	}
	secret, err := encrypt(s.master, seed, kid)
	if err != nil {
		return Key{}, err
	}
	key := Key{KID: kid, Name: strings.TrimSpace(name), JWK: jwk, Holder: holder, CreatedAt: time.Now().UTC().Format(time.RFC3339), Imported: imported}
	s.doc.Keys = append(s.doc.Keys, entry{Key: key, Secret: secret})
	if err := s.save(); err != nil {
		s.doc.Keys = s.doc.Keys[:len(s.doc.Keys)-1]
		return Key{}, err
	}
	return key, nil
}

// Generate makes a new key pair here and keeps it.
func (s *Store) Generate(name string, holder aos.Party) (Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seed, _, err := aos.GenerateKey()
	if err != nil {
		return Key{}, err
	}
	defer wipe(seed)
	return s.add(seed, name, holder, false)
}

// Import brings in a key made elsewhere: the content of the key.json that the
// reference tool writes (a private Ed25519 JWK).
func (s *Store) Import(keyFile []byte, name string, holder aos.Party) (Key, error) {
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		D   string `json:"d"`
	}
	if err := json.Unmarshal(keyFile, &jwk); err != nil || jwk.Kty != "OKP" || jwk.Crv != "Ed25519" || jwk.D == "" {
		return Key{}, ErrNotAKey
	}
	seed, err := b64.DecodeString(jwk.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return Key{}, ErrNotAKey
	}
	defer wipe(seed)
	// the public half the file states must be the one of its private half
	if public, err := aos.PublicOfSeed(seed); err != nil || (jwk.X != "" && public.X != jwk.X) {
		return Key{}, ErrNotAKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.add(seed, name, holder, true)
}

// Replace marks a key as replaced: it seals nothing more. It stays in the
// store, since what it sealed is still verified with its public half.
func (s *Store) Replace(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return ErrLocked
	}
	for i := range s.doc.Keys {
		if s.doc.Keys[i].KID == kid {
			if s.doc.Keys[i].ReplacedAt == "" {
				s.doc.Keys[i].ReplacedAt = time.Now().UTC().Format(time.RFC3339)
				return s.save()
			}
			return nil
		}
	}
	return ErrNotFound
}

// Rename changes the name and the holder a key is kept under.
func (s *Store) Rename(kid, name string, holder aos.Party) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return ErrLocked
	}
	if holder.Identifiers == nil {
		holder.Identifiers = []aos.Identifier{}
	}
	for i := range s.doc.Keys {
		if s.doc.Keys[i].KID == kid {
			s.doc.Keys[i].Name, s.doc.Keys[i].Holder = strings.TrimSpace(name), holder
			return s.save()
		}
	}
	return ErrNotFound
}

// Use hands the seed of a key to one act, then wipes it. A replaced key is
// given only when the act says it may be (a proof for the directory may still
// be asked of it; a seal may not).
func (s *Store) Use(kid string, evenReplaced bool, act func(seed []byte) error) error {
	s.mu.Lock()
	if s.master == nil {
		s.mu.Unlock()
		return ErrLocked
	}
	var found *entry
	for i := range s.doc.Keys {
		if s.doc.Keys[i].KID == kid {
			found = &s.doc.Keys[i]
		}
	}
	if found == nil {
		s.mu.Unlock()
		return ErrNotFound
	}
	if found.ReplacedAt != "" && !evenReplaced {
		s.mu.Unlock()
		return ErrReplaced
	}
	seed, err := decrypt(s.master, found.Secret, found.KID)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	defer wipe(seed)
	return act(seed)
}

// Backup gives the keystore as it is on disk: the keys stay encrypted under
// the passphrase, which is needed to restore them.
func (s *Store) Backup() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil {
		return nil, ErrNone
	}
	if s.master == nil {
		return nil, ErrLocked
	}
	data, err := json.MarshalIndent(s.doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Restore brings in the keys of a backup, opened with the passphrase it was
// made under. Keys already here are left as they are. It says how many came in.
func (s *Store) Restore(backup []byte, passphrase string) (int, error) {
	doc, err := parse(backup)
	if err != nil {
		return 0, err
	}
	theirs, err := open(doc, passphrase)
	if err != nil {
		return 0, err
	}
	defer wipe(theirs)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master == nil {
		return 0, ErrLocked
	}
	before := len(s.doc.Keys)
	added := 0
next:
	for _, e := range doc.Keys {
		for _, mine := range s.doc.Keys {
			if mine.KID == e.KID {
				continue next
			}
		}
		seed, err := decrypt(theirs, e.Secret, e.KID)
		if err != nil {
			s.doc.Keys = s.doc.Keys[:before]
			return 0, ErrNotBackup
		}
		// the public half is drawn again from the private one: a backup cannot lie about it
		jwk, err := aos.PublicOfSeed(seed)
		if err != nil {
			wipe(seed)
			s.doc.Keys = s.doc.Keys[:before]
			return 0, ErrNotBackup
		}
		kid, _ := aos.KeyID(jwk)
		secret, err := encrypt(s.master, seed, kid)
		wipe(seed)
		if err != nil || kid != e.KID {
			s.doc.Keys = s.doc.Keys[:before]
			return 0, ErrNotBackup
		}
		e.JWK, e.Secret = jwk, secret
		s.doc.Keys = append(s.doc.Keys, e)
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if err := s.save(); err != nil {
		s.doc.Keys = s.doc.Keys[:before]
		return 0, err
	}
	return added, nil
}
