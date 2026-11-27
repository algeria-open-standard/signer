package aos

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The time of a seal, witnessed by a key directory (AOS Seals, section 6; AOS
// Trust, 5.8).
//
// A seal says who, not when: the date of a segment is its issuer's word. So
// the holder of a key sends the fingerprint of the seal it just made to the
// directory, which writes it in its public log with the time and answers with
// a receipt. The receipt stays beside the seal, in seals.json. The directory
// sees a fingerprint and a key, never the file.

const (
	// WitnessRequestType is the "typ" of what the holder of a key sends to a directory.
	WitnessRequestType = "aos-witness-request+jws"
	// ReceiptType is the "typ" of what the directory answers.
	ReceiptType = "aos-witness+jws"
	// EvidenceWitness is the type of the evidence that carries a receipt, beside a seal.
	EvidenceWitness = "aos-witness"
	// ToleranceSeconds is how far a declared date may run ahead of the proven one
	// before a reader points it out: clocks differ.
	ToleranceSeconds = 300
)

var (
	digestText = regexp.MustCompile(`^sha-256:[0-9a-f]{64}$`)
	// the time of a receipt is the time of an entry of the log: UTC, to the second
	secondForm  = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$`)
	compactPart = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	schemeForm  = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
)

// Directory is a key directory whose receipts and answers a verifier believes:
// it is known by the key it seals with.
type Directory struct {
	KID     string `json:"kid"`
	JWK     *JWK   `json:"jwk,omitempty"`
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
}

// Trust is what a verifier holds from outside the file: the keys it knows, and
// the directories whose receipts it believes.
type Trust struct {
	Keys        []TrustKey  `json:"keys"`
	Directories []Directory `json:"directories,omitempty"`
}

// SealFingerprint is the fingerprint of a seal: SHA-256 over the ASCII bytes
// of "<protected>.<signature>", the two strings of its entry in seals.json as
// they are written there. It covers the signature value and the header that
// names the key; it holds nothing of the segment.
func SealFingerprint(entry SealEntry) string {
	sum := sha256.Sum256([]byte(entry.Protected + "." + entry.Signature))
	return "sha-256:" + hex.EncodeToString(sum[:])
}

// DirectoryName is the name a directory goes by in a request and in a receipt:
// the host of its address, with its port if it has one, in lowercase.
func DirectoryName(address string) string {
	if schemeForm.MatchString(address) {
		if u, err := url.Parse(address); err == nil && u.Host != "" {
			return strings.ToLower(u.Host)
		}
	}
	return strings.ToLower(address)
}

// compact is a JWS in compact serialization, read without judging its signature.
type compact struct {
	header    map[string]json.RawMessage
	payload   []byte
	input     []byte
	signature []byte
}

func readCompact(text string) (*compact, string) {
	parts := strings.Split(strings.TrimSpace(text), ".")
	if len(parts) != 3 {
		return nil, "not a JWS in compact serialization"
	}
	for _, p := range parts {
		if !compactPart.MatchString(p) {
			return nil, "not a JWS in compact serialization"
		}
	}
	head, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, "a JWS whose header is not readable: not base64url"
	}
	if problem := jsonProblem(head); problem != "" {
		return nil, "a JWS whose header is not readable: " + problem
	}
	header := objectOf(head)
	if header == nil {
		return nil, "a JWS whose header is not readable: not an object"
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, "a JWS whose payload is not base64url"
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, "a JWS whose signature is not base64url"
	}
	return &compact{header: header, payload: payload, input: []byte(parts[0] + "." + parts[1]), signature: signature}, ""
}

// objectOf reads some bytes as a JSON object, the way the standard reads JSON
// (no member twice); nil when they are not one.
func objectOf(data []byte) map[string]json.RawMessage {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' || jsonProblem(data) != "" {
		return nil
	}
	return members(data)
}

// only says whether an object holds exactly these members: the shapes of a
// request and of a receipt are closed.
func only(m map[string]json.RawMessage, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, has := m[n]; !has {
			return false
		}
	}
	return true
}

// closedHeader checks the three members of the header of a request or of a
// receipt, and nothing else: an allowed algorithm, the type, the key.
func closedHeader(h map[string]json.RawMessage) (alg, typ, kid string, ok bool) {
	alg, okAlg := textOf(h, "alg")
	typ, _ = textOf(h, "typ")
	kid, okKid := textOf(h, "kid")
	return alg, typ, kid, only(h, "alg", "typ", "kid") && okAlg && okKid && (alg == "EdDSA" || alg == "ES256")
}

func signCompact(typ string, payload, seed []byte) (string, error) {
	jwk, err := PublicOfSeed(seed)
	if err != nil {
		return "", err
	}
	kid, err := KeyID(jwk)
	if err != nil {
		return "", err
	}
	head, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{"EdDSA", typ, kid})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(head) + "." + b64.EncodeToString(payload)
	return input + "." + b64.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(input))), nil
}

// plain writes a small JSON object in the order given, without escaping what HTML fears.
func plain(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// WitnessRequest asks a directory to witness a seal: a compact JWS, signed
// with the key that made the seal, over { fingerprint, directory }. Only the
// holder of the key can ask, and the request is good for the directory it
// names alone. Nothing of the file is in it.
func WitnessRequest(entry SealEntry, seed []byte, directory string) (string, error) {
	jwk, err := PublicOfSeed(seed)
	if err != nil {
		return "", err
	}
	kid, err := KeyID(jwk)
	if err != nil {
		return "", err
	}
	raw, err := b64.DecodeString(entry.Protected)
	if sealed, _ := textOf(objectOf(raw), "kid"); err != nil || sealed != kid {
		return "", errors.New("this seal was not made with this key: only the key that sealed asks for its seal to be witnessed")
	}
	return RequestFor(SealFingerprint(entry), seed, directory)
}

// RequestFor is the request itself, for a fingerprint: what WitnessRequest
// signs once it has checked whose seal it is.
func RequestFor(fingerprint string, seed []byte, directory string) (string, error) {
	payload, err := plain(struct {
		Fingerprint string `json:"fingerprint"`
		Directory   string `json:"directory"`
	}{fingerprint, DirectoryName(directory)})
	if err != nil {
		return "", err
	}
	return signCompact(WitnessRequestType, payload, seed)
}

// WitnessAsk is what a directory reads of a request before it looks the key
// up. Holds checks the signature, once the directory has found the key it
// published under that identifier.
type WitnessAsk struct {
	Fingerprint string
	KID         string
	Holds       func(public JWK) bool
	// Code and Problem say what is wrong with a request that is not one: invalid, wrong_directory.
	Code    string
	Problem string
}

// ReadWitnessRequest reads a request as a directory does (AOS Trust, 5.8.1,
// steps 1 and 2).
func ReadWitnessRequest(text, directory string) WitnessAsk {
	jws, problem := readCompact(text)
	if problem != "" {
		return WitnessAsk{Code: "invalid", Problem: "the request is " + problem}
	}
	alg, typ, kid, ok := closedHeader(jws.header)
	if typ != WitnessRequestType {
		return WitnessAsk{Code: "invalid", Problem: fmt.Sprintf("type %q is not %s", typ, WitnessRequestType)}
	}
	if !ok {
		return WitnessAsk{Code: "invalid", Problem: "the header must give an allowed algorithm, its type and the identifier of the key, and nothing else"}
	}
	payload := objectOf(jws.payload)
	fingerprint, okPrint := textOf(payload, "fingerprint")
	named, okName := textOf(payload, "directory")
	if payload == nil || !only(payload, "fingerprint", "directory") || !okPrint || !digestText.MatchString(fingerprint) || !okName {
		return WitnessAsk{Code: "invalid", Problem: `the payload must give "fingerprint" (sha-256: and 64 hexadecimal digits) and "directory"`}
	}
	if strings.ToLower(named) != DirectoryName(directory) {
		return WitnessAsk{Code: "wrong_directory", Problem: fmt.Sprintf("this request is for %s, not for this directory", named)}
	}
	return WitnessAsk{Fingerprint: fingerprint, KID: kid, Holds: func(public JWK) bool {
		id, err := KeyID(public)
		if err != nil || id != kid {
			return false
		}
		if of, err := algorithmOf(public); err != nil || of != alg {
			return false
		}
		held, _ := signedBy(public, jws.input, jws.signature)
		return held
	}}
}

// LogPlace is the place of an entry in the public log of a directory.
type LogPlace struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// ReceiptClaim is what a receipt says: the payload of AOS Trust, 5.8.2, its
// members in their order.
type ReceiptClaim struct {
	Fingerprint string   `json:"fingerprint"`
	KID         string   `json:"kid"`
	WitnessedAt string   `json:"witnessedAt"`
	Directory   string   `json:"directory"`
	Log         LogPlace `json:"log"`
}

// MakeReceipt is the receipt a directory gives: a compact JWS, sealed with the
// key of the directory, over what it wrote in its log. A tool that seals never
// makes one; it is here for whoever stands in for a directory.
func MakeReceipt(claim ReceiptClaim, directorySeed []byte) (string, error) {
	claim.Directory = DirectoryName(claim.Directory)
	payload, err := plain(claim)
	if err != nil {
		return "", err
	}
	return signCompact(ReceiptType, payload, directorySeed)
}

// ReceiptCheck is what a receipt is worth beside a seal.
type ReceiptCheck struct {
	// Status: proven (of this seal, sealed by a directory the verifier believes),
	// unknown-directory (of this seal, sealed with a key the verifier does not
	// know: it proves nothing to this verifier), invalid.
	Status         string
	Why            string
	At             string
	Directory      string
	DirectoryKeyID string
	Log            LogPlace
	// By is the directory that witnessed, when the status is proven.
	By *Directory
}

// CheckReceipt checks a receipt against the seal it lies beside, by the steps
// of AOS Seals, 6.4, in their order.
func CheckReceipt(receipt string, entry SealEntry, directories []Directory) ReceiptCheck {
	bad := func(format string, args ...any) ReceiptCheck {
		return ReceiptCheck{Status: "invalid", Why: fmt.Sprintf(format, args...)}
	}
	// 1. a JWS in compact serialization, its header and payload JSON objects without a repeated member
	jws, problem := readCompact(receipt)
	if problem != "" {
		return bad("the receipt is %s", problem)
	}
	// 2. its type, its algorithm, nothing else in its header, and the members of its payload in their form
	alg, typ, directoryKey, ok := closedHeader(jws.header)
	if typ != ReceiptType {
		return bad("the receipt has type %q, not %s", typ, ReceiptType)
	}
	if !ok {
		return bad("the header of the receipt must give an allowed algorithm, its type and the identifier of the key of the directory, and nothing else")
	}
	p := objectOf(jws.payload)
	place := objectOf(p["log"])
	fingerprint, okPrint := textOf(p, "fingerprint")
	kid, okKid := textOf(p, "kid")
	at, okAt := textOf(p, "witnessedAt")
	name, okName := textOf(p, "directory")
	seq, okSeq := wholeNumber(place["seq"])
	hash, okHash := textOf(place, "hash")
	if p == nil || place == nil || !only(p, "fingerprint", "kid", "witnessedAt", "directory", "log") || !only(place, "seq", "hash") ||
		!okPrint || !digestText.MatchString(fingerprint) || !okKid || !okAt || !secondForm.MatchString(at) || !okName || !okSeq || seq < 1 || !okHash || !digestText.MatchString(hash) {
		return bad("the receipt does not give a fingerprint, a key, a time, a directory and a place in its log")
	}
	// 3. the receipt must be of this seal: its fingerprint, and the key that made it
	raw, err := b64.DecodeString(entry.Protected)
	sealKey, _ := textOf(objectOf(raw), "kid")
	if err != nil || fingerprint != SealFingerprint(entry) || kid != sealKey {
		return bad("the receipt is of another seal")
	}
	out := ReceiptCheck{At: at, Directory: name, DirectoryKeyID: directoryKey, Log: LogPlace{Seq: seq, Hash: hash}}
	// 4. the key of the directory, among the directories the verifier believes
	var known *Directory
	for i := range directories {
		if directories[i].KID == directoryKey {
			known = &directories[i]
			break
		}
	}
	if known == nil {
		out.Status, out.Why = "unknown-directory", fmt.Sprintf("the receipt bears the seal of a directory this verifier does not know (%s): it is not counted", name)
		return out
	}
	// 5. the seal of the directory on the receipt, with that key, whose type must be the one of the algorithm
	holds := false
	if known.JWK != nil {
		if of, err := algorithmOf(*known.JWK); err == nil && of == alg {
			holds, _ = signedBy(*known.JWK, jws.input, jws.signature)
		}
	}
	if !holds {
		out.Status, out.Why = "invalid", "the seal of the directory on the receipt does not hold"
		return out
	}
	by := *known
	if by.Name == "" {
		by.Name = name
	}
	out.Status, out.By = "proven", &by
	return out
}

// Witness names the directory that witnessed a seal.
type Witness struct {
	KID  string `json:"kid"`
	Name string `json:"name"`
}

// SealTime is what is known of when a seal was made: proven, when a directory
// the verifier believes witnessed it, or declared, when there is only the date
// its segment gives.
type SealTime struct {
	Status string    `json:"status"` // proven, declared
	At     string    `json:"at"`
	By     *Witness  `json:"by,omitempty"`
	Log    *LogPlace `json:"log,omitempty"`
}

// evidences reads what lies beside a seal, in its unprotected header: the
// receipts of the type the standard defines, how many evidences of another
// type, and what is wrong with a header that is not what the standard describes.
func evidences(entry SealEntry) (receipts []json.RawMessage, others []string, problem string) {
	header := bytes.TrimSpace(entry.Header)
	if len(header) == 0 {
		return nil, nil, ""
	}
	m := objectOf(header)
	if m == nil {
		return nil, nil, "the unprotected header of the seal is not an object"
	}
	if _, has := m["aosEvidence"]; !has {
		return nil, nil, ""
	}
	items, ok := listOf(m, "aosEvidence")
	if !ok {
		return nil, nil, `"aosEvidence" is not a list`
	}
	for _, item := range items {
		object := objectOf(item)
		kind, said := textOf(object, "type")
		switch {
		case object == nil || !said:
			return nil, nil, "an evidence does not say its type"
		case kind != EvidenceWitness:
			others = append(others, kind)
		default:
			receipts = append(receipts, object["receipt"])
		}
	}
	return receipts, others, ""
}

// TimeOf gives the time of one seal: the earliest that a believed directory
// witnessed, or else the date its segment declares (AOS Seals, 6.4 and 6.5).
// The findings are those of the receipts that lie beside the seal.
func TimeOf(entry SealEntry, declared string, directories []Directory) (SealTime, []Finding) {
	findings := []Finding{}
	say := func(level, code, message string) {
		findings = append(findings, Finding{Level: level, Code: code, Message: message})
	}
	var proven *ReceiptCheck
	receipts, others, problem := evidences(entry)
	if problem != "" {
		say("error", "witness-invalid", problem)
	}
	for _, kind := range others {
		say("warning", "evidence-unknown", fmt.Sprintf("evidence of type %q, which this reader does not know: it is not counted", kind))
	}
	for _, raw := range receipts {
		var receipt string
		_ = json.Unmarshal(raw, &receipt)
		found := CheckReceipt(receipt, entry, directories)
		switch found.Status {
		case "invalid":
			say("error", "witness-invalid", found.Why)
		case "unknown-directory":
			say("warning", "witness-unknown", found.Why)
		default:
			if proven == nil || parseTime(found.At).Before(parseTime(proven.At)) {
				kept := found
				proven = &kept
			}
		}
	}
	if proven == nil {
		return SealTime{Status: "declared", At: declared}, findings
	}
	// the seal existed when the directory saw it: a header that says it was written later is wrong, clocks apart
	if parseTime(declared).After(parseTime(proven.At).Add(ToleranceSeconds * time.Second)) {
		say("warning", "declared-after-proven", fmt.Sprintf("the segment says it was written on %s, and %s witnessed its seal on %s, before: the declared date is wrong", declared, proven.By.Name, proven.At))
	}
	place := proven.Log
	return SealTime{Status: "proven", At: proven.At, By: &Witness{KID: proven.By.KID, Name: proven.By.Name}, Log: &place}, findings
}

// SealOf is one seal of a segment as a directory is asked to witness it.
type SealOf struct {
	Index       int
	KeyID       string
	Fingerprint string
	Entry       SealEntry
}

// SealsOf gives the seals of a segment, each with its fingerprint. sequence 0
// means the last segment.
func SealsOf(data []byte, sequence int) (int, []SealOf, error) {
	file, err := Open(data)
	if err != nil {
		return 0, nil, err
	}
	segment := segmentOf(file, sequence)
	if segment == nil {
		return 0, nil, refuse("the file holds no segment %d", sequence)
	}
	present, entries, problem := readSeals(segment)
	if !present {
		return 0, nil, refuse("segment %d bears no seal: there is nothing to witness", segment.Sequence)
	}
	if problem != "" {
		return 0, nil, refuse("%s", problem)
	}
	raw, _, _ := ReadHeader(segment)
	out := []SealOf{}
	for i, entry := range entries {
		out = append(out, SealOf{Index: i, KeyID: CheckSeal(raw, entry).KeyID, Fingerprint: SealFingerprint(entry), Entry: entry})
	}
	return segment.Sequence, out, nil
}

func segmentOf(file *File, sequence int) *Segment {
	if sequence == 0 {
		return file.Segments[len(file.Segments)-1]
	}
	for _, s := range file.Segments {
		if s.Sequence == sequence {
			return s
		}
	}
	return nil
}

// AttachReceipt puts a receipt beside the seal it witnesses, in seals.json.
// Nothing else changes: the header and the parts stay byte for byte, and so do
// the two strings of every seal. Any segment may receive one, at any time: no
// header says anything of the evidence that lies beside a seal. A receipt that
// is not of this seal, or that a believed directory did not seal, is not kept.
func AttachReceipt(data []byte, sequence, index int, receipt string, directories []Directory) ([]byte, error) {
	file, err := Open(data)
	if err != nil {
		return nil, err
	}
	segment := segmentOf(file, sequence)
	if segment == nil {
		return nil, refuse("the file holds no segment %d", sequence)
	}
	present, entries, problem := readSeals(segment)
	if !present || problem != "" || index < 0 || index >= len(entries) {
		return nil, refuse("segment %d has no seal %d to put a receipt beside", segment.Sequence, index+1)
	}
	if found := CheckReceipt(receipt, entries[index], directories); found.Status == "invalid" {
		return nil, refuse("this receipt is not kept: %s", found.Why)
	}
	// the header of the seal keeps what it held, in its order; the receipt comes after what lay there
	header, err := withEvidence(entries[index].Header, receipt)
	if err != nil {
		return nil, refuse("this receipt is not kept: %v", err)
	}
	entries[index].Header = header
	rewritten, err := pretty(struct {
		Signatures []SealEntry `json:"signatures"`
	}{entries})
	if err != nil {
		return nil, err
	}
	out := []Entry{{Name: "mimetype", Data: []byte(file.MediaType)}}
	for _, s := range file.Segments {
		for _, f := range s.Files {
			content := f.Data
			if s == segment && f.Name == "seals.json" {
				content = rewritten
			}
			out = append(out, Entry{Name: s.Dir() + "/" + f.Name, Data: content})
		}
	}
	return WriteZip(out)
}

// withEvidence adds a receipt to the unprotected header of a seal, leaving its
// other members where they were.
func withEvidence(header json.RawMessage, receipt string) (json.RawMessage, error) {
	evidence, err := plain(struct {
		Type    string `json:"type"`
		Receipt string `json:"receipt"`
	}{EvidenceWitness, receipt})
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(header)) == 0 {
		return json.RawMessage(`{"aosEvidence":[` + string(evidence) + `]}`), nil
	}
	if objectOf(header) == nil {
		return nil, errors.New("the unprotected header of the seal is not an object")
	}
	// the members in the order they were written
	dec := json.NewDecoder(bytes.NewReader(header))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteByte('{')
	placed := false
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		key, _ := name.(string)
		out.WriteString(quote(key) + ":")
		if key != "aosEvidence" {
			out.Write(value)
			continue
		}
		var items []json.RawMessage
		if json.Unmarshal(value, &items) != nil {
			return nil, errors.New(`"aosEvidence" is not a list`)
		}
		out.WriteByte('[')
		for _, item := range items {
			out.Write(item)
			out.WriteByte(',')
		}
		out.Write(evidence)
		out.WriteByte(']')
		placed = true
	}
	if !placed {
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		out.WriteString(`"aosEvidence":[` + string(evidence) + `]`)
	}
	out.WriteByte('}')
	return json.RawMessage(out.Bytes()), nil
}

// LogEntry is an entry of the public log of a directory (AOS Trust, 5.8.3),
// its members in the order its hash covers them.
type LogEntry struct {
	Seq      int64           `json:"seq"`
	At       string          `json:"at"`
	Kind     string          `json:"kind"`
	KID      *string         `json:"kid"`
	Holder   json.RawMessage `json:"holder"`
	Detail   json.RawMessage `json:"detail"`
	Previous *string         `json:"previous"`
	Hash     string          `json:"hash,omitempty"`
}

// HashOf is the hash of an entry: over the entry written as JSON without its
// hash, members in the order of the specification, no whitespace, text as it is.
func (e LogEntry) HashOf() string {
	e.Hash = ""
	if len(e.Holder) == 0 {
		e.Holder = json.RawMessage("null")
	}
	if len(e.Detail) == 0 {
		e.Detail = json.RawMessage("{}")
	}
	var holder, detail bytes.Buffer
	if json.Compact(&holder, e.Holder) == nil {
		e.Holder = holder.Bytes()
	}
	if json.Compact(&detail, e.Detail) == nil {
		e.Detail = detail.Bytes()
	}
	body, err := plain(e)
	if err != nil {
		return ""
	}
	return Digest(body, "sha-256")
}

// CheckReceiptAgainstLog checks a receipt against the public log it names: the
// receipt must point at an entry that says the same thing, and whose hash is
// the hash of what it says. why says what is wrong; "" when nothing is.
func CheckReceiptAgainstLog(found ReceiptCheck, fingerprint string, entries []LogEntry) (why string) {
	for _, e := range entries {
		if e.Seq != found.Log.Seq {
			continue
		}
		if e.HashOf() != e.Hash {
			return fmt.Sprintf("entry %d of the log does not have the hash it bears", e.Seq)
		}
		said, _ := textOf(objectOf(e.Detail), "fingerprint")
		if e.Hash != found.Log.Hash || e.Kind != "seal-witnessed" || e.At != found.At || said != fingerprint {
			return fmt.Sprintf("entry %d of the log is not the one the receipt describes", e.Seq)
		}
		return ""
	}
	return fmt.Sprintf("the log shown does not hold entry %d", found.Log.Seq)
}
