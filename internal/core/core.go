// Package core is AOS Signer without its window: the keystore, the files that
// are open, the requests waiting for an approval, the journal and the
// settings. The window and the local API are two ways into it.
package core

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/keystore"
)

// Version of the application.
const Version = "0.1.0"

// Port is where the local API listens, on 127.0.0.1 only.
const Port = 47615

// Limits of what is kept in memory.
const (
	MaxFile        = 64 << 20
	maxOpenFiles   = 12
	maxPending     = 6
	requestTTL     = 5 * time.Minute
	pairingTTL     = 2 * time.Minute
	journalKept    = 2000
	defaultLockMin = 10
)

// Errors a caller tells apart.
var (
	ErrNoFile     = errors.New("this file is no longer open")
	ErrTooLarge   = errors.New("file too large")
	ErrCannotSeal = errors.New("this file cannot be sealed")
	// ErrCannotShare: not an employee file that can be read, or a part named that is not in it.
	ErrCannotShare = errors.New("no copy of this file can be prepared")
	// ErrOtherHolder: the key is held by another company than the issuer the file names.
	ErrOtherHolder = errors.New("this key is held by another company than the issuer of the file")
	ErrNoRequest   = errors.New("no such request")
	ErrBusy        = errors.New("too many requests are waiting")
	ErrChallenge   = errors.New("not a challenge of a directory")
	ErrOtherKey    = errors.New("the challenge names another key")
	ErrExpired     = errors.New("the challenge has expired")
)

// Requester is what was allowed to ask for seals: a web origin, or software
// paired with a code.
type Requester struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // web, software
	Name      string `json:"name"` // the origin, or the name the software gave
	AllowedAt string `json:"allowedAt"`
	// TokenHash is the SHA-256 of the token of paired software. The token itself is not kept.
	TokenHash string `json:"tokenHash,omitempty"`
}

// Settings are kept in clear beside the keystore: nothing in them is secret.
type Settings struct {
	Lang        string `json:"lang"`
	LockMinutes int    `json:"lockMinutes"`
	API         bool   `json:"api"`
	// Directory is the address of the key directory in use; DirectoryKey the
	// identifier of the key the person confirmed for it. Directories holds every
	// key ever confirmed: receipts made under an earlier one stay believed.
	Directory    string            `json:"directory"`
	DirectoryKey string            `json:"directoryKey"`
	Directories  []PinnedDirectory `json:"directories"`
	Requesters   []Requester       `json:"requesters"`
}

// JournalLine is one seal that was set.
type JournalLine struct {
	At        string `json:"at"`
	File      string `json:"file"`
	Digest    string `json:"digest"`
	Issuer    string `json:"issuer"`
	Person    string `json:"person"`
	KID       string `json:"kid"`
	KeyName   string `json:"keyName"`
	Requester string `json:"requester"` // empty: sealed from the window
	// Fingerprint is the fingerprint of the seal: what a directory witnesses.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Witness says whether the directory witnessed the seal (the statuses of
	// Witnessing), WitnessedAt when, and WitnessCode why it refused.
	Witness     string `json:"witness,omitempty"`
	WitnessedAt string `json:"witnessedAt,omitempty"`
	WitnessCode string `json:"witnessCode,omitempty"`
	// Act: empty for a seal set here; "witness" for a seal already set, here or elsewhere, whose date was witnessed afterwards from here.
	Act string `json:"act,omitempty"`
}

// KeyFit says how a key of the store stands to the issuer a file names.
type KeyFit struct {
	KID string `json:"kid"`
	// Fit: same (an identifier in common and none in conflict), other (the
	// holder is someone else: this key cannot seal the file), unknown (the key
	// has no identifier to compare).
	Fit string `json:"fit"`
}

// Inspection is a file as the window shows it.
type Inspection struct {
	ID     string      `json:"id"`
	Name   string      `json:"name"`
	Size   int         `json:"size"`
	Digest string      `json:"digest"`
	Report *aos.Report `json:"report"`
	// Person is who the file is about, when it says so.
	Person string `json:"person"`
	// Issuer is the issuer of the last segment: the one a seal set now would speak for.
	Issuer *aos.Party `json:"issuer"`
	// CanSeal: the file holds together and its last segment bears no seal.
	CanSeal bool `json:"canSeal"`
	// WhyNot: sealed (the last segment already bears seals), invalid.
	WhyNot string `json:"whyNot,omitempty"`
	// Directory: none (no directory set), unconfirmed (its key was never
	// confirmed), asked, unreachable, changed (it answers, and not with the key
	// that was confirmed).
	Directory string   `json:"directory"`
	Keys      []KeyFit `json:"keys"`
	// Sealed: this is the result of a seal set here, not yet saved.
	Sealed bool `json:"sealed"`
	// Witness: what became of asking the directory to witness the seal set here,
	// or the seals witnessed later. nil for a file that was only opened.
	Witness *Witnessing `json:"witness,omitempty"`
	// CanWitness: a seal of this file was made with a key of this store and its
	// date is only declared: the directory can still be asked to witness it.
	CanWitness bool `json:"canWitness"`
	// HR is what an employee file holds: its parts by segment, the months whose
	// payslips are there, and those payslips. nil for any other format.
	HR *aos.HRContent `json:"hr,omitempty"`
	// Copy: this is a copy prepared here to be shared, some parts withheld, not yet saved.
	Copy bool `json:"copy,omitempty"`
}

type opened struct {
	id      string
	name    string
	data    []byte
	sealed  bool
	copy    bool
	witness *Witnessing
	at      time.Time
}

// Request is something asked through the local API, waiting for the person.
type Request struct {
	ID        string      `json:"id"`
	Kind      string      `json:"kind"` // access, seal
	Requester string      `json:"requester"`
	From      string      `json:"from"` // web, software
	CreatedAt string      `json:"createdAt"`
	Status    string      `json:"status"` // pending, approved, denied, expired, withdrawn
	Reason    string      `json:"reason,omitempty"`
	File      *Inspection `json:"file,omitempty"`
	// Seal says with which key an approved request was sealed.
	Seal *SealedWith `json:"seal,omitempty"`

	requesterID string
	result      string // id of the sealed file
	created     time.Time
	done        chan struct{}
	// settling: the person answered and the answer is being carried out. Nothing else may settle the request meanwhile.
	settling bool
}

// SealedWith is what the requester learns of the key that sealed its file:
// nothing that is not in the sealed file or in a directory already.
type SealedWith struct {
	KID    string `json:"kid"`
	Holder string `json:"holder"`
	// Issuer says how the holder of the key stands to the issuer the file names:
	// same (an identifier in common, none in conflict), unknown (the key carries
	// no identifier to compare). A key held by someone else is refused before
	// any seal is set, so "other" is never what a sealed request says here.
	Issuer string `json:"issuer"`
	// Witness says whether the directory witnessed the seal, and when.
	Witness *Witnessing `json:"witness,omitempty"`
}

// App is the application.
type App struct {
	Store *keystore.Store
	// Notify is called when a request arrives: the window comes forward.
	Notify func()
	// Lookup asks a directory about a key, KeyOf which key a directory seals
	// with, Ask for a seal to be witnessed; replaced in tests.
	Lookup func(directory string, pinned aos.Directory, kid string) (*aos.TrustKey, error)
	KeyOf  func(address string) (kid string, jwk aos.JWK, err error)
	Ask    func(directory, request string) (receipt, code string, err error)

	mu       sync.Mutex
	dir      string
	settings Settings
	journal  []JournalLine
	files    map[string]*opened
	requests []*Request
	active   time.Time
	// rested: the open files were already put down for the time nobody has
	// been there; closed counts each time they are, so that the window knows.
	rested  bool
	closed  uint64
	pairing *pairing
}

type pairing struct {
	code    string
	expires time.Time
	tries   int
}

// New opens the application on a directory of data. Nothing is written
// there, and the directory itself is not made, until there is something to
// keep: whoever only reads files leaves no trace on the computer.
func New(dir string) (*App, error) {
	store, err := keystore.Open(dir)
	if err != nil {
		return nil, err
	}
	a := &App{Store: store, dir: dir, files: map[string]*opened{}, active: time.Now(), Lookup: askDirectory, KeyOf: directoryKey, Ask: askWitness}
	a.settings = Settings{Lang: "en", LockMinutes: defaultLockMin, API: true, Requesters: []Requester{}, Directories: []PinnedDirectory{}}
	if data, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
		_ = json.Unmarshal(data, &a.settings)
	}
	a.settings = tidy(a.settings)
	if data, err := os.ReadFile(filepath.Join(dir, "journal.json")); err == nil {
		_ = json.Unmarshal(data, &a.journal)
	}
	if a.journal == nil {
		a.journal = []JournalLine{}
	}
	return a, nil
}

// DataDir is where AOS Signer keeps its data for this user.
func DataDir() (string, error) {
	if custom := os.Getenv("AOS_SIGNER_DIR"); custom != "" {
		return custom, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "AOS Signer"), nil
}

func tidy(s Settings) Settings {
	if s.Lang != "ar" {
		s.Lang = "en"
	}
	if s.LockMinutes < 1 || s.LockMinutes > 240 {
		s.LockMinutes = defaultLockMin
	}
	s.Directory = strings.TrimRight(strings.TrimSpace(s.Directory), "/")
	if s.Requesters == nil {
		s.Requesters = []Requester{}
	}
	if s.Directories == nil {
		s.Directories = []PinnedDirectory{}
	}
	// the key in use is one that was confirmed, or there is none
	confirmed := false
	for _, d := range s.Directories {
		confirmed = confirmed || (d.KID == s.DirectoryKey && s.DirectoryKey != "")
	}
	if !confirmed || s.Directory == "" {
		s.DirectoryKey = ""
	}
	return s
}

func (a *App) write(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(a.dir, name+".new")
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, name))
}

func token(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha-256:" + hex.EncodeToString(sum[:])
}

// ---- lock ---------------------------------------------------------------------------------

// Touch records that the person is there: the lock waits again.
func (a *App) Touch() {
	a.mu.Lock()
	a.active = time.Now()
	a.rested = false
	a.mu.Unlock()
}

// Tick does what is due when nobody has been there for the delay of the
// settings, and lets old requests expire. The window calls it as it asks for
// the state.
//
// After the delay an open keystore is locked, which forgets the open files.
// The files are forgotten just the same when there is no keystore, or a
// locked one: a screen left alone does not go on showing the file someone was
// reading, whatever the state of the keys. Nothing is written for it.
func (a *App) Tick() {
	a.mu.Lock()
	idle := time.Since(a.active) > time.Duration(a.settings.LockMinutes)*time.Minute
	now := time.Now()
	for _, r := range a.requests {
		if r.Status == "pending" && !r.settling && now.Sub(r.created) > requestTTL {
			r.Status = "expired"
			close(r.done)
		}
	}
	// once for each time nobody is there: a file opened by whoever comes back is theirs to read
	rest := idle && !a.rested
	if idle {
		a.rested = true
	}
	a.mu.Unlock()
	switch {
	case idle && a.Store.Unlocked():
		a.Lock()
	case rest:
		a.forget()
	}
}

// Lock locks the keystore and forgets the files that were open.
func (a *App) Lock() {
	a.Store.Lock()
	a.forget()
}

// forget puts down the files that were open, those a request still waits for
// set aside, and counts it.
func (a *App) forget() {
	a.mu.Lock()
	for id := range a.files {
		if !a.heldByRequest(id) {
			delete(a.files, id)
		}
	}
	a.closed++
	a.mu.Unlock()
}

// Closed counts the times the open files were put down, by the lock or
// because nobody was there. The window watches it: when it moves, what it
// showed of a file is no longer the application's to answer for.
func (a *App) Closed() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

func (a *App) heldByRequest(id string) bool {
	for _, r := range a.requests {
		if r.Status == "pending" && r.File != nil && r.File.ID == id {
			return true
		}
		if (r.Status == "approved" || r.Status == "pending") && r.result == id {
			return true
		}
	}
	return false
}

// ---- settings and journal ---------------------------------------------------------------

// Settings gives the settings.
func (a *App) Settings() Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.settings
	out.Requesters = append([]Requester{}, a.settings.Requesters...)
	for i := range out.Requesters {
		out.Requesters[i].TokenHash = ""
	}
	out.Directories = append([]PinnedDirectory{}, a.settings.Directories...)
	return out
}

// SaveSettings changes the language, the delay and the API switch. Requesters
// and the directory are changed by their own acts.
func (a *App) SaveSettings(lang string, lockMinutes int, api bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := a.settings
	next.Lang, next.LockMinutes, next.API = lang, lockMinutes, api
	a.settings = tidy(next)
	return a.write("settings.json", a.settings)
}

// APIOn says whether the local API answers.
func (a *App) APIOn() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.API
}

// Journal gives what was sealed, the latest first.
func (a *App) Journal() []JournalLine {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]JournalLine, 0, len(a.journal))
	for i := len(a.journal) - 1; i >= 0; i-- {
		out = append(out, a.journal[i])
	}
	return out
}

// ---- files --------------------------------------------------------------------------------

func (a *App) keep(name string, data []byte, sealed bool) *opened {
	f := &opened{id: token(8), name: name, data: data, sealed: sealed, at: time.Now()}
	a.mu.Lock()
	defer a.mu.Unlock()
	// the oldest file nobody waits for makes room
	for len(a.files) >= maxOpenFiles {
		oldest := ""
		for id, x := range a.files {
			if !a.heldByRequest(id) && (oldest == "" || x.at.Before(a.files[oldest].at)) {
				oldest = id
			}
		}
		if oldest == "" {
			break
		}
		delete(a.files, oldest)
	}
	a.files[f.id] = f
	return f
}

func (a *App) file(id string) (*opened, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.files[id]
	if f == nil {
		return nil, ErrNoFile
	}
	return f, nil
}

// Open takes a file in and says what it is.
func (a *App) Open(name string, data []byte) (*Inspection, error) {
	if len(data) > MaxFile {
		return nil, ErrTooLarge
	}
	return a.inspect(a.keep(filepath.Base(name), data, false)), nil
}

// Inspection gives again what is known of an open file.
func (a *App) Inspection(id string) (*Inspection, error) {
	f, err := a.file(id)
	if err != nil {
		return nil, err
	}
	return a.inspect(f), nil
}

// Bytes gives an open file, to save it.
func (a *App) Bytes(id string) (name string, data []byte, err error) {
	f, err := a.file(id)
	if err != nil {
		return "", nil, err
	}
	return f.name, f.data, nil
}

// Close forgets an open file.
func (a *App) Close(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.heldByRequest(id) {
		delete(a.files, id)
	}
}

// what this computer knows of keys: its own, held by whom their owner says
func (a *App) ownTrust() []aos.TrustKey {
	out := []aos.TrustKey{}
	for _, k := range a.Store.Keys() {
		if len(k.Holder.Identifiers) == 0 {
			continue
		}
		jwk := k.JWK
		out = append(out, aos.TrustKey{KID: k.KID, JWK: &jwk, Holder: k.Holder, Source: "direct"})
	}
	return out
}

// verify judges a file of any format of the standard: its container, its
// chain, its seals and their times always, and its content when this tool
// holds the rules of its format (.hr). The report says which (Content).
func verify(data []byte, trust aos.Trust) *aos.Report {
	return aos.VerifyFile(data, trust)
}

func (a *App) inspect(f *opened) *Inspection {
	out := &Inspection{ID: f.id, Name: f.name, Size: len(f.data), Digest: digestOf(f.data), Directory: "none", Keys: []KeyFit{}, Sealed: f.sealed, Witness: f.witness, Copy: f.copy}
	// a receipt is believed under any key the person confirmed for a directory
	trust := aos.Trust{Keys: a.ownTrust(), Directories: a.believed()}
	report := verify(f.data, trust)
	// the keys this computer does not know are asked of the directory, when one is set and its key confirmed
	directory, pinned, confirmed := a.directory()
	if directory != "" && !confirmed {
		out.Directory = "unconfirmed"
	}
	if confirmed {
		out.Directory = "asked"
		asked := map[string]bool{}
		found := false
		for _, s := range report.Segments {
			for _, seal := range s.Seals {
				if !seal.Valid || seal.Origin == nil || seal.Origin.Status != "unknown-key" || asked[seal.KeyID] {
					continue
				}
				asked[seal.KeyID] = true
				key, err := a.Lookup(directory, pinned, seal.KeyID)
				if err != nil {
					out.Directory = "unreachable"
					if errors.Is(err, ErrDirectoryKey) {
						out.Directory = "changed"
					}
					continue
				}
				if key != nil {
					trust.Keys = append(trust.Keys, *key)
					found = true
				}
			}
		}
		if found {
			report = verify(f.data, trust)
		}
	}
	out.Report = report
	file, err := aos.Open(f.data)
	if err != nil {
		out.WhyNot = "invalid"
		return out
	}
	out.HR = aos.DescribeHR(f.data)
	last := file.Segments[len(file.Segments)-1]
	if _, header, problems := aos.ReadHeader(last); header != nil && len(problems) == 0 {
		issuer := header.Issuer
		out.Issuer = &issuer
		for _, k := range a.Store.Keys() {
			if k.ReplacedAt == "" {
				out.Keys = append(out.Keys, KeyFit{KID: k.KID, Fit: fit(k.Holder, issuer)})
			}
		}
	}
	// the person a file is about is known for an employee file only
	for i := len(file.Segments) - 1; i >= 0 && out.Person == "" && file.Format == aos.HR.ID; i-- {
		if raw := file.Segments[i].File("parts/identity.json"); raw != nil {
			if id, ok := aos.ReadIdentity(raw); ok {
				out.Person = strings.TrimSpace(id.Person.GivenNames + " " + id.Person.FamilyName)
			}
		}
	}
	switch {
	case !report.Valid:
		out.WhyNot = "invalid"
	case len(report.Segments) > 0 && report.Segments[len(report.Segments)-1].Sealing != aos.Unsealed:
		out.WhyNot = "sealed"
	default:
		out.CanSeal = true
	}
	out.CanWitness = confirmed && len(a.toWitness(report)) > 0
	return out
}

// copyName names the copy of a file that is prepared to be shared.
func copyName(name string) string {
	ext := filepath.Ext(name)
	return strings.TrimSuffix(name, ext) + "-copy" + ext
}

// Share prepares a copy of an open employee file without the parts named: the
// holder of a file may give it without some of its parts, and its seals stay
// valid. No key is needed, and the file that was opened is not changed. The
// copy is read again before it is handed back.
func (a *App) Share(fileID string, drop []aos.Drop) (*Inspection, error) {
	f, err := a.file(fileID)
	if err != nil {
		return nil, err
	}
	content := aos.DescribeHR(f.data)
	if content == nil {
		return nil, ErrCannotShare
	}
	// only a part that is there, in a segment of the file, can be withheld
	there := map[aos.Drop]bool{}
	for _, s := range content.Segments {
		for _, p := range s.Parts {
			if p.There {
				there[aos.Drop{Sequence: s.Sequence, Path: p.Path}] = true
			}
		}
	}
	for _, d := range drop {
		if !there[d] {
			return nil, ErrCannotShare
		}
	}
	data, err := aos.Withhold(f.data, drop)
	if err != nil {
		return nil, ErrCannotShare
	}
	g := a.keep(copyName(f.name), data, false)
	g.copy = true
	return a.inspect(g), nil
}

// sealAt names one seal of a file: its segment, and its rank among the seals of that segment.
type sealAt struct {
	sequence, index int
	kid             string
	fingerprint     string
}

// toWitness gives the seals of a file that were made with a key of this store
// and whose date is only declared: those the directory can be asked to
// witness from here.
func (a *App) toWitness(report *aos.Report) []sealAt {
	out := []sealAt{}
	for _, s := range report.Segments {
		for i, seal := range s.Seals {
			if !seal.Valid || seal.Time == nil || seal.Time.Status != "declared" {
				continue
			}
			if _, own := a.Store.Key(seal.KeyID); own {
				out = append(out, sealAt{sequence: s.Sequence, index: i, kid: seal.KeyID, fingerprint: seal.Fingerprint})
			}
		}
	}
	return out
}

var spaces = regexp.MustCompile(`\s+`)

// fit is the rule a reader applies (AOS Trust, 2.1): the holder is the issuer
// when they have an identifier in common and none in conflict, a conflict
// being the same scheme with another value.
func fit(holder, issuer aos.Party) string {
	if len(holder.Identifiers) == 0 {
		return "unknown"
	}
	same := func(x, y string) bool {
		return strings.EqualFold(spaces.ReplaceAllString(x, ""), spaces.ReplaceAllString(y, ""))
	}
	shared, conflict := false, false
	for _, h := range holder.Identifiers {
		for _, i := range issuer.Identifiers {
			if h.Scheme != i.Scheme {
				continue
			}
			if same(h.Value, i.Value) {
				shared = true
			} else {
				conflict = true
			}
		}
	}
	if shared && !conflict {
		return "same"
	}
	return "other"
}

func sealedName(name string) string {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if strings.HasSuffix(base, "-unsealed") {
		return strings.TrimSuffix(base, "-unsealed") + ext
	}
	return base + "-sealed" + ext
}

// Seal sets the seal of a key on the last segment of an open file. The result
// is a new open file, verified, and a line of the journal.
func (a *App) Seal(fileID, kid, requester string) (*Inspection, error) {
	f, err := a.file(fileID)
	if err != nil {
		return nil, err
	}
	before := a.inspect(f)
	if !before.CanSeal {
		return nil, ErrCannotSeal
	}
	key, ok := a.Store.Key(kid)
	if !ok {
		return nil, keystore.ErrNotFound
	}
	// a seal of the issuer made with the key of someone else is one every reader who knows the key refuses: it is not set
	if before.Issuer != nil && fit(key.Holder, *before.Issuer) == "other" {
		return nil, ErrOtherHolder
	}
	directory, _, confirmed := a.directory()
	var sealed []byte
	var request, fingerprint string
	sequence, index := 0, 0
	if err := a.Store.Use(kid, false, func(seed []byte) error {
		var err error
		if sealed, err = aos.SealLast(f.data, seed); err != nil {
			return err
		}
		// the request to the directory is signed with the same key, while it is at hand: no further question is asked
		at, seals, err := aos.SealsOf(sealed, 0)
		if err != nil || len(seals) == 0 {
			return ErrCannotSeal
		}
		sequence, index, fingerprint = at, seals[0].Index, seals[0].Fingerprint
		if confirmed {
			request, err = aos.WitnessRequest(seals[0].Entry, seed, directory)
		}
		return err
	}); err != nil {
		return nil, err
	}
	// the seal is set whatever the directory answers: a seal that is not witnessed is a seal, its date only declared
	sealed, witnessing := a.witness(sealed, sequence, index, request)
	kept := a.keep(sealedName(f.name), sealed, true)
	kept.witness = &witnessing
	out := a.inspect(kept)
	// what was just written is read again: a seal that does not verify is never handed over
	if n := len(out.Report.Segments); !out.Report.Valid || n == 0 || out.Report.Segments[n-1].Sealing != aos.Sealed {
		a.Close(out.ID)
		return nil, ErrCannotSeal
	}
	line := JournalLine{At: time.Now().UTC().Format(time.RFC3339), File: out.Name, Digest: out.Digest, Person: out.Person, KID: kid, KeyName: key.Name, Requester: requester, Fingerprint: fingerprint, Witness: witnessing.Status, WitnessedAt: witnessing.At, WitnessCode: witnessing.Code}
	if out.Issuer != nil {
		line.Issuer = out.Issuer.Name
	}
	a.mu.Lock()
	a.journal = append(a.journal, line)
	if len(a.journal) > journalKept {
		a.journal = a.journal[len(a.journal)-journalKept:]
	}
	err = a.write("journal.json", a.journal)
	a.mu.Unlock()
	return out, err
}

// ---- proof for a directory --------------------------------------------------------------

var challengeForm = regexp.MustCompile(`^aos-directory-proof:v1:(.+):(\d+):([A-Za-z0-9_-]{43}):([A-Za-z0-9_-]+):(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$`)

// Challenge is a challenge of a directory, read.
type Challenge struct {
	Directory    string `json:"directory"`
	Organisation string `json:"organisation"`
	KID          string `json:"kid"`
	Expires      string `json:"expires"`
	Expired      bool   `json:"expired"`
	// KeyName is the name of the key of the store it names; empty when it names none.
	KeyName string `json:"keyName"`
	Known   bool   `json:"known"`
}

// ReadChallenge says what a challenge asks, without proving anything.
func (a *App) ReadChallenge(text string) (*Challenge, error) {
	m := challengeForm.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return nil, ErrChallenge
	}
	c := &Challenge{Directory: m[1], Organisation: m[2], KID: m[3], Expires: m[5]}
	if at, err := time.Parse(time.RFC3339, m[5]); err != nil || time.Now().After(at) {
		c.Expired = true
	}
	if key, ok := a.Store.Key(c.KID); ok {
		c.Known, c.KeyName = true, key.Name
	}
	return c, nil
}

// Prove answers a challenge of a directory with the key it names.
func (a *App) Prove(text string) (string, error) {
	text = strings.TrimSpace(text)
	c, err := a.ReadChallenge(text)
	if err != nil {
		return "", err
	}
	if !c.Known {
		return "", ErrOtherKey
	}
	if c.Expired {
		return "", ErrExpired
	}
	proof := ""
	err = a.Store.Use(c.KID, true, func(seed []byte) error {
		var err error
		proof, err = aos.Prove(text, seed)
		return err
	})
	return proof, err
}

// PublicFile is the public half of a key as the directory expects it: the
// key.pub.json of the reference tool.
func (a *App) PublicFile(kid string) ([]byte, error) {
	key, ok := a.Store.Key(kid)
	if !ok {
		return nil, keystore.ErrNotFound
	}
	data, err := json.MarshalIndent(key.JWK, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ---- requests of the local API ------------------------------------------------------------

// Requests gives the requests that wait for the person.
func (a *App) Requests() []*Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []*Request{}
	for _, r := range a.requests {
		if r.Status == "pending" {
			copy := *r
			out = append(out, &copy)
		}
	}
	return out
}

func (a *App) push(r *Request) (*Request, error) {
	a.mu.Lock()
	pending := 0
	for _, x := range a.requests {
		if x.Status == "pending" {
			pending++
			// one question at a time from someone who is not allowed yet
			if r.Kind == "access" && x.Kind == "access" && x.Requester == r.Requester {
				a.mu.Unlock()
				return x, nil
			}
		}
	}
	if pending >= maxPending {
		a.mu.Unlock()
		return nil, ErrBusy
	}
	r.ID, r.Status, r.created, r.done = token(12), "pending", time.Now(), make(chan struct{})
	r.CreatedAt = r.created.UTC().Format(time.RFC3339)
	a.requests = append(a.requests, r)
	// what is settled and old is dropped
	kept := a.requests[:0]
	for _, x := range a.requests {
		if x.Status == "pending" || time.Since(x.created) < 2*requestTTL {
			kept = append(kept, x)
		}
	}
	a.requests = kept
	notify := a.Notify
	a.mu.Unlock()
	if notify != nil {
		notify()
	}
	return r, nil
}

// AskAccess records that a web origin asks to be allowed to ask for seals.
func (a *App) AskAccess(origin string) (*Request, error) {
	return a.push(&Request{Kind: "access", Requester: origin, From: "web"})
}

// AskSeal records that an allowed requester asks for a seal on a file.
func (a *App) AskSeal(requester Requester, name string, data []byte) (*Request, error) {
	in, err := a.Open(name, data)
	if err != nil {
		return nil, err
	}
	r, err := a.push(&Request{Kind: "seal", Requester: requester.Name, From: requester.Kind, File: in, requesterID: requester.ID})
	if err != nil {
		a.Close(in.ID)
	}
	return r, err
}

// Request gives a request by its identifier, as its requester may see it.
func (a *App) Request(id string) (*Request, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.requests {
		if r.ID == id {
			copy := *r
			return &copy, nil
		}
	}
	return nil, ErrNoRequest
}

// Wait waits until a request is settled, or for a while.
func (a *App) Wait(id string, d time.Duration) {
	a.mu.Lock()
	var done chan struct{}
	for _, r := range a.requests {
		if r.ID == id {
			done = r.done
		}
	}
	a.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(d):
	}
}

// Result gives the sealed file of an approved request, to the requester that asked for it.
func (a *App) Result(id, requesterID string) (name string, data []byte, err error) {
	a.mu.Lock()
	var found *Request
	for _, r := range a.requests {
		if r.ID == id && r.requesterID == requesterID {
			found = r
		}
	}
	a.mu.Unlock()
	if found == nil || found.Status != "approved" || found.result == "" {
		return "", nil, ErrNoRequest
	}
	return a.Bytes(found.result)
}

// settle runs an act on a request that waits, then gives it the state the act
// returns. A request that was settled meanwhile (it expired) keeps its state.
func (a *App) settle(id string, act func(r *Request) (status string, err error)) error {
	a.mu.Lock()
	var found *Request
	for _, r := range a.requests {
		if r.ID == id && r.Status == "pending" && !r.settling {
			found = r
		}
	}
	if found != nil {
		found.settling = true
	}
	a.mu.Unlock()
	if found == nil {
		return ErrNoRequest
	}
	status, err := act(found)
	a.mu.Lock()
	defer a.mu.Unlock()
	found.settling = false
	if err != nil {
		return err
	}
	if found.Status == "pending" {
		found.Status = status
		close(found.done)
	}
	return nil
}

// Withdraw takes back a request that waits, for the requester that made it: it
// leaves the window and can no longer be approved. A request that was answered
// already keeps its state. It gives the state the request is left in, and
// whether this call is what withdrew it.
func (a *App) Withdraw(id string) (status string, withdrawn bool, err error) {
	// an answer of the person that is being carried out is let finish: a seal is never made for a request that reads as withdrawn
	for tries := 0; ; tries++ {
		a.mu.Lock()
		var found *Request
		for _, r := range a.requests {
			if r.ID == id {
				found = r
			}
		}
		if found == nil {
			a.mu.Unlock()
			return "", false, ErrNoRequest
		}
		if found.Status != "pending" || (found.settling && tries >= 250) {
			status = found.Status
			a.mu.Unlock()
			return status, false, nil
		}
		if found.settling {
			a.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			continue
		}
		found.Status = "withdrawn"
		close(found.done)
		file := found.File
		a.mu.Unlock()
		if file != nil {
			a.Close(file.ID)
		}
		return "withdrawn", true, nil
	}
}

// Deny refuses a request.
func (a *App) Deny(id string) error {
	return a.settle(id, func(r *Request) (string, error) {
		if r.File != nil {
			defer a.Close(r.File.ID)
		}
		return "denied", nil
	})
}

// Approve grants a request: an origin is allowed from now on, or the file is
// sealed with the key the person chose. A seal that cannot be set leaves the
// request waiting, so that the person may choose again or refuse.
func (a *App) Approve(id, kid string) (*Inspection, error) {
	var out *Inspection
	err := a.settle(id, func(r *Request) (string, error) {
		if r.Kind == "access" {
			_, err := a.allow(Requester{Kind: "web", Name: r.Requester})
			return "approved", err
		}
		sealed, err := a.Seal(r.File.ID, kid, r.Requester)
		if err != nil {
			return "", err
		}
		out = sealed
		with := &SealedWith{KID: kid, Issuer: "unknown"}
		if key, ok := a.Store.Key(kid); ok {
			with.Holder = key.Holder.Name
			if r.File != nil && r.File.Issuer != nil {
				with.Issuer = fit(key.Holder, *r.File.Issuer)
			}
		}
		with.Witness = sealed.Witness
		a.mu.Lock()
		r.result, r.Seal = sealed.ID, with
		a.mu.Unlock()
		return "approved", nil
	})
	return out, err
}

func (a *App) allow(r Requester) (Requester, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.settings.Requesters {
		if x.Kind == r.Kind && x.Name == r.Name && r.Kind == "web" {
			return x, nil
		}
	}
	r.ID, r.AllowedAt = token(6), time.Now().UTC().Format(time.RFC3339)
	a.settings.Requesters = append(a.settings.Requesters, r)
	return r, a.write("settings.json", a.settings)
}

// Forget removes a requester: it must ask again.
func (a *App) Forget(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := []Requester{}
	for _, x := range a.settings.Requesters {
		if x.ID != id {
			kept = append(kept, x)
		}
	}
	a.settings.Requesters = kept
	return a.write("settings.json", a.settings)
}

// Origin finds an allowed web origin.
func (a *App) Origin(origin string) (Requester, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.settings.Requesters {
		if x.Kind == "web" && x.Name == origin {
			return x, true
		}
	}
	return Requester{}, false
}

// Software finds paired software by its token.
func (a *App) Software(tok string) (Requester, bool) {
	sum := sha256.Sum256([]byte(tok))
	hash := hex.EncodeToString(sum[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.settings.Requesters {
		if x.Kind == "software" && x.TokenHash == hash {
			return x, true
		}
	}
	return Requester{}, false
}

// StartPairing shows a code for software to pair with: eight digits, good for two minutes.
func (a *App) StartPairing() (code string, expires time.Time) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	n := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) % 100_000_000
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pairing = &pairing{code: fmt.Sprintf("%08d", n), expires: time.Now().Add(pairingTTL)}
	return a.pairing.code, a.pairing.expires
}

// Pair gives a token to software that knows the code shown in the window.
// Three wrong codes end the pairing.
func (a *App) Pair(name, code string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return "", errors.New("name")
	}
	a.mu.Lock()
	p := a.pairing
	if p == nil || time.Now().After(p.expires) {
		a.pairing = nil
		a.mu.Unlock()
		return "", ErrNoRequest
	}
	if code != p.code {
		if p.tries++; p.tries >= 3 {
			a.pairing = nil
		}
		a.mu.Unlock()
		return "", ErrNoRequest
	}
	a.pairing = nil
	a.mu.Unlock()
	tok := token(32)
	sum := sha256.Sum256([]byte(tok))
	if _, err := a.allow(Requester{Kind: "software", Name: name, TokenHash: hex.EncodeToString(sum[:])}); err != nil {
		return "", err
	}
	return tok, nil
}
