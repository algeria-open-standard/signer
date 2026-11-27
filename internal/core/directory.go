package core

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/algeria-open-standard/signer/internal/aos"
)

// A key directory, as AOS Signer deals with one (AOS Trust, section 5).
//
// The directory is known by the key it seals with. That key is fetched once,
// when the person sets the address, shown for the person to confirm, and kept.
// From then on every answer of the directory about a key, and every receipt it
// gives, is checked against that kept key: a directory that starts sealing
// with another key is not believed until the person confirms the new one.
// Keys confirmed before stay believed for the receipts made under them.

var (
	// errDirectoryDown: the directory did not answer, or not as a directory does.
	errDirectoryDown = errors.New("the directory did not answer")
	// ErrDirectoryKey: the directory answers, and not with the key the person confirmed.
	ErrDirectoryKey = errors.New("the directory does not seal with the key that was confirmed")
	// ErrDirectoryAddress: not an address a directory may have.
	ErrDirectoryAddress = errors.New("directory address")
	// ErrDirectoryDown: the directory could not be asked.
	ErrDirectoryDown = errDirectoryDown
	// ErrNothingToWitness: no seal of this file is one a key of this store could have witnessed now.
	ErrNothingToWitness = errors.New("no seal of this file can be witnessed from here")
)

// PinnedDirectory is a key a directory seals with, as the person confirmed it.
type PinnedDirectory struct {
	Address  string  `json:"address"`
	KID      string  `json:"kid"`
	JWK      aos.JWK `json:"jwk"`
	PinnedAt string  `json:"pinnedAt"`
}

// DirectoryLook is what a directory says of itself, before the person confirms it.
type DirectoryLook struct {
	Address string  `json:"address"`
	Name    string  `json:"name"`
	KID     string  `json:"kid"`
	JWK     aos.JWK `json:"jwk"`
	// Pinned: this is the key already confirmed for this address.
	Pinned bool `json:"pinned"`
}

var client = &http.Client{Timeout: 6 * time.Second}

func fetch(address string, into any) (status int, err error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "aos-signer")
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, nil
	}
	return res.StatusCode, json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(into)
}

// directoryAddress tidies an address and says whether a directory may have it:
// https, or http on this computer for development.
func directoryAddress(address string) (string, bool) {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	ok := strings.HasPrefix(address, "https://") || strings.HasPrefix(address, "http://127.0.0.1") || strings.HasPrefix(address, "http://localhost")
	if u, err := url.Parse(address); err != nil || u.Host == "" {
		ok = false
	}
	return address, ok
}

// directoryKey fetches the key a directory says it seals with.
func directoryKey(address string) (kid string, jwk aos.JWK, err error) {
	var own struct {
		KID string  `json:"kid"`
		JWK aos.JWK `json:"jwk"`
	}
	if status, err := fetch(address+"/.well-known/aos/directory-key.json", &own); err != nil || status != http.StatusOK {
		return "", aos.JWK{}, errDirectoryDown
	}
	// the identifier is the thumbprint of the key: a directory cannot name one key and give another
	if id, err := aos.KeyID(own.JWK); err != nil || id != own.KID || aos.ValidPublic(own.JWK) != "" {
		return "", aos.JWK{}, errDirectoryDown
	}
	return own.KID, own.JWK, nil
}

// askDirectory asks a key directory about one key: the answer is sealed by the
// directory, and is believed only when that seal is the one of the key the
// person confirmed. Only the identifier of the key is sent. A key the
// directory does not hold gives nil.
func askDirectory(directory string, pinned aos.Directory, kid string) (*aos.TrustKey, error) {
	var answer struct {
		Payload    string `json:"payload"`
		Signatures []struct {
			Protected string `json:"protected"`
			Signature string `json:"signature"`
		} `json:"signatures"`
	}
	status, err := fetch(directory+"/keys/"+url.PathEscape(kid)+".json", &answer)
	if status == http.StatusNotFound {
		return nil, nil
	}
	if err != nil || status != http.StatusOK || len(answer.Signatures) == 0 {
		return nil, errDirectoryDown
	}
	b64 := base64.RawURLEncoding
	sig := answer.Signatures[0]
	var head struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		KID string `json:"kid"`
	}
	raw, err := b64.DecodeString(sig.Protected)
	if err != nil || json.Unmarshal(raw, &head) != nil || head.Typ != "aos-directory+jws" {
		return nil, errDirectoryDown
	}
	signature, err := b64.DecodeString(sig.Signature)
	if err != nil {
		return nil, errDirectoryDown
	}
	if pinned.JWK == nil || head.KID != pinned.KID || !aos.SignedBy(*pinned.JWK, head.Alg, []byte(sig.Protected+"."+answer.Payload), signature) {
		return nil, ErrDirectoryKey
	}
	payload, err := b64.DecodeString(answer.Payload)
	if err != nil {
		return nil, errDirectoryDown
	}
	var key aos.TrustKey
	if err := json.Unmarshal(payload, &key); err != nil || key.KID != kid {
		return nil, errDirectoryDown
	}
	return &key, nil
}

// askWitness sends a witness request to a directory (AOS Trust, 5.8.1). The
// body is the request and nothing else: a signed fingerprint. It gives the
// receipt, or the code of the refusal of the directory.
func askWitness(directory, request string) (receipt, code string, err error) {
	req, err := http.NewRequest(http.MethodPost, directory+"/witness", strings.NewReader(request))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/jose")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "aos-signer")
	res, err := client.Do(req)
	if err != nil {
		return "", "", errDirectoryDown
	}
	defer res.Body.Close()
	var answer struct {
		Receipt string `json:"receipt"`
		Error   struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	decoded := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&answer)
	switch {
	case (res.StatusCode == http.StatusOK || res.StatusCode == http.StatusCreated) && decoded == nil && answer.Receipt != "":
		return answer.Receipt, "", nil
	case res.StatusCode >= 400 && res.StatusCode < 500 && decoded == nil && answer.Error.Code != "":
		return "", answer.Error.Code, nil
	}
	return "", "", errDirectoryDown
}

// ---- the directory of the settings --------------------------------------------------------

// LookDirectory asks a directory which key it seals with, for the person to
// confirm before anything of it is believed.
func (a *App) LookDirectory(address string) (*DirectoryLook, error) {
	address, ok := directoryAddress(address)
	if !ok {
		return nil, ErrDirectoryAddress
	}
	kid, jwk, err := a.KeyOf(address)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return &DirectoryLook{Address: address, Name: aos.DirectoryName(address), KID: kid, JWK: jwk, Pinned: a.settings.Directory == address && a.settings.DirectoryKey == kid}, nil
}

// PinDirectory sets the directory and keeps the key the person confirmed for
// it. Keys confirmed before are kept: receipts made under them stay believed.
func (a *App) PinDirectory(address string, jwk aos.JWK) error {
	address, ok := directoryAddress(address)
	if !ok {
		return ErrDirectoryAddress
	}
	kid, err := aos.KeyID(jwk)
	if err != nil || aos.ValidPublic(jwk) != "" {
		return ErrDirectoryAddress
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := []PinnedDirectory{{Address: address, KID: kid, JWK: jwk, PinnedAt: time.Now().UTC().Format(time.RFC3339)}}
	for _, d := range a.settings.Directories {
		if d.KID == kid {
			kept[0].PinnedAt = d.PinnedAt
			continue
		}
		kept = append(kept, d)
	}
	a.settings.Directory, a.settings.DirectoryKey, a.settings.Directories = address, kid, kept
	return a.write("settings.json", a.settings)
}

// ClearDirectory unsets the directory. The keys confirmed before are kept.
func (a *App) ClearDirectory() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings.Directory, a.settings.DirectoryKey = "", ""
	return a.write("settings.json", a.settings)
}

// ForgetDirectoryKey stops believing a key confirmed before. The key of the
// directory in use is forgotten by unsetting the directory.
func (a *App) ForgetDirectoryKey(kid string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := []PinnedDirectory{}
	for _, d := range a.settings.Directories {
		if d.KID != kid || (kid == a.settings.DirectoryKey && a.settings.Directory != "") {
			kept = append(kept, d)
		}
	}
	a.settings.Directories = kept
	return a.write("settings.json", a.settings)
}

// CheckDirectory asks the directory in use which key it seals with now:
// same, changed (with the key it shows), unreachable, none.
func (a *App) CheckDirectory() (state, kid string) {
	directory, pinned, ok := a.directory()
	if !ok {
		return "none", ""
	}
	now, _, err := a.KeyOf(directory)
	switch {
	case err != nil:
		return "unreachable", ""
	case now != pinned.KID:
		return "changed", now
	}
	return "same", now
}

// directory gives the directory in use and the key confirmed for it; ok is
// false when none is set or its key was never confirmed.
func (a *App) directory() (address string, pinned aos.Directory, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.Directory == "" || a.settings.DirectoryKey == "" {
		return a.settings.Directory, aos.Directory{}, false
	}
	for _, d := range a.settings.Directories {
		if d.KID == a.settings.DirectoryKey {
			jwk := d.JWK
			return a.settings.Directory, aos.Directory{KID: d.KID, JWK: &jwk, Name: aos.DirectoryName(a.settings.Directory), Address: a.settings.Directory}, true
		}
	}
	return a.settings.Directory, aos.Directory{}, false
}

// believed gives the directories whose receipts this computer believes: every
// key the person confirmed, the one in use and those before it.
func (a *App) believed() []aos.Directory {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []aos.Directory{}
	for _, d := range a.settings.Directories {
		jwk := d.JWK
		out = append(out, aos.Directory{KID: d.KID, JWK: &jwk, Name: aos.DirectoryName(d.Address), Address: d.Address})
	}
	return out
}

// ---- witnessing -----------------------------------------------------------------------------

// Witnessing says what became of asking the directory to witness a seal.
type Witnessing struct {
	// Status:
	//   witnessed    the receipt of the directory is beside the seal
	//   not-set      no directory is set
	//   unconfirmed  a directory is set and its key was never confirmed
	//   unreachable  the directory did not answer
	//   refused      the directory answered no: Code says why
	//   key-changed  the directory answered with a receipt it sealed with another key than the one confirmed
	//   invalid      what the directory answered is not a receipt of this seal
	Status string `json:"status"`
	// Code is the refusal of the directory: unknown_key, key_not_active, rate_limited, wrong_directory, signature_invalid, invalid.
	Code string `json:"code,omitempty"`
	// At is the time the directory witnessed the seal.
	At        string `json:"at,omitempty"`
	Directory string `json:"directory,omitempty"`
}

// witness asks the directory in use for the receipt of one seal and puts it
// beside that seal. request is the signed fingerprint made with the key of the
// seal; it is all that leaves this computer. The file comes back as it was
// when the seal could not be witnessed.
func (a *App) witness(data []byte, sequence, index int, request string) ([]byte, Witnessing) {
	directory, pinned, ok := a.directory()
	switch {
	case directory == "":
		return data, Witnessing{Status: "not-set"}
	case !ok:
		return data, Witnessing{Status: "unconfirmed", Directory: aos.DirectoryName(directory)}
	}
	out := Witnessing{Directory: pinned.Name}
	receipt, code, err := a.Ask(directory, request)
	switch {
	case err != nil:
		out.Status = "unreachable"
		return data, out
	case code != "":
		out.Status, out.Code = "refused", code
		return data, out
	}
	_, seals, err := aos.SealsOf(data, sequence)
	if err != nil || index >= len(seals) {
		out.Status = "invalid"
		return data, out
	}
	// the receipt is believed only under the key the person confirmed for this directory
	found := aos.CheckReceipt(receipt, seals[index].Entry, []aos.Directory{pinned})
	switch found.Status {
	case "unknown-directory":
		out.Status = "key-changed"
		return data, out
	case "invalid":
		out.Status = "invalid"
		return data, out
	}
	witnessed, err := aos.AttachReceipt(data, sequence, index, receipt, []aos.Directory{pinned})
	if err != nil {
		out.Status = "invalid"
		return data, out
	}
	out.Status, out.At = "witnessed", found.At
	return witnessed, out
}

// ErrNoDirectory: no directory is set, or its key was never confirmed.
var ErrNoDirectory = errors.New("no directory is set")

// WitnessFile asks the directory to witness the seals of an open file that
// were made with a key of this store and whose date is only declared: a file
// sealed while the directory could not be reached, or before one was set, or
// sealed elsewhere with a key that is also here. A
// seal may be witnessed on any segment; the receipt then proves that the seal
// existed on the day it was witnessed, not before. The result is a new open
// file when a receipt was gained, and the same file, with what the directory
// answered, when none was.
func (a *App) WitnessFile(fileID string) (*Inspection, error) {
	f, err := a.file(fileID)
	if err != nil {
		return nil, err
	}
	directory, _, confirmed := a.directory()
	if !confirmed {
		return nil, ErrNoDirectory
	}
	before := a.inspect(f)
	todo := a.toWitness(before.Report)
	if len(todo) == 0 {
		return nil, ErrNothingToWitness
	}
	data := f.data
	var gained []sealAt
	times := map[string]string{}
	var last, failed *Witnessing
	for _, s := range todo {
		request := ""
		if err := a.Store.Use(s.kid, true, func(seed []byte) error {
			_, seals, err := aos.SealsOf(data, s.sequence)
			if err != nil || s.index >= len(seals) {
				return ErrNothingToWitness
			}
			request, err = aos.WitnessRequest(seals[s.index].Entry, seed, directory)
			return err
		}); err != nil {
			return nil, err
		}
		var w Witnessing
		if data, w = a.witness(data, s.sequence, s.index, request); w.Status == "witnessed" {
			gained, last = append(gained, s), &w
			times[s.fingerprint] = w.At
		} else {
			failed = &w
		}
	}
	if len(gained) == 0 {
		a.mu.Lock()
		f.witness = failed
		a.mu.Unlock()
		return a.inspect(f), nil
	}
	kept := a.keep(f.name, data, false)
	kept.witness = last
	if failed != nil {
		kept.witness = failed
	}
	out := a.inspect(kept)
	// the journal is a list of acts, and no line of it is rewritten: the seal keeps the line that says it was not
	// witnessed when it was set, and the witnessing gets a line of its own. Two files sealed from the same export
	// with the same key bear the same seal: nothing here could tell which of their lines to complete.
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range gained {
		line := JournalLine{At: time.Now().UTC().Format(time.RFC3339), File: out.Name, Digest: out.Digest, Person: out.Person, KID: s.kid, Fingerprint: s.fingerprint, Witness: "witnessed", WitnessedAt: times[s.fingerprint], Act: "witness"}
		if key, ok := a.Store.Key(s.kid); ok {
			line.KeyName = key.Name
		}
		// the issuer is the one of the segment whose seal was witnessed, which need not be the last
		for _, segment := range out.Report.Segments {
			if segment.Sequence == s.sequence && segment.Issuer != nil {
				line.Issuer = segment.Issuer.Name
			}
		}
		a.journal = append(a.journal, line)
	}
	if len(a.journal) > journalKept {
		a.journal = a.journal[len(a.journal)-journalKept:]
	}
	return out, a.write("journal.json", a.journal)
}
