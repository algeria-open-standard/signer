package aos

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
)

// Seals: detached JWS (RFC 7515) over the exact bytes of a segment header
// (AOS Seals, sections 2 to 4). A seal is made by a legal person; a signature
// by a natural person uses the same mechanics with kind "signature".
//
// This package verifies EdDSA and ES256, the two algorithms every verifier
// must know. The list is closed. A seal is made in two moves, so that the
// private key never has to be where the file is written: SealInput gives the
// bytes to sign, whoever holds the key signs them, and the signature comes
// back alone. Seal does both for a party that holds its own Ed25519 seed: the
// tests, and a tool run by the holder of the key.

// SealType is the "typ" of a seal.
const SealType = "aos-seal+jws"

var b64 = base64.RawURLEncoding

// JWK is a public key as the standard carries it: OKP Ed25519 or EC P-256.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
}

// Digest writes the digest of some bytes as the standard does:
// "sha-256:<lowercase hex>". An algorithm the standard does not name gives "".
func Digest(data []byte, algorithm string) string {
	var h hash.Hash
	switch algorithm {
	case "sha-256":
		h = sha256.New()
	case "sha-384":
		h = sha512.New384()
	case "sha-512":
		h = sha512.New()
	default:
		return ""
	}
	h.Write(data)
	return algorithm + ":" + hex.EncodeToString(h.Sum(nil))
}

// KeyID is the identifier of a key: its JWK thumbprint (RFC 7638), SHA-256,
// base64url. The same key has the same identifier everywhere.
func KeyID(k JWK) (string, error) {
	// RFC 7638: the required members only, in lexicographic order, without whitespace
	var canonical string
	switch {
	case k.Kty == "OKP" && k.X != "":
		canonical = fmt.Sprintf(`{"crv":%s,"kty":"OKP","x":%s}`, quote(k.Crv), quote(k.X))
	case k.Kty == "EC" && k.X != "" && k.Y != "":
		canonical = fmt.Sprintf(`{"crv":%s,"kty":"EC","x":%s,"y":%s}`, quote(k.Crv), quote(k.X), quote(k.Y))
	default:
		return "", fmt.Errorf("unsupported key type: %s", k.Kty)
	}
	sum := sha256.Sum256([]byte(canonical))
	return b64.EncodeToString(sum[:]), nil
}

func quote(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

// algorithmOf is the one algorithm a key verifies: it is never left to the file.
func algorithmOf(k JWK) (string, error) {
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519":
		return "EdDSA", nil
	case k.Kty == "EC" && k.Crv == "P-256":
		return "ES256", nil
	}
	return "", fmt.Errorf("no allowed algorithm for a %s %s key", k.Kty, k.Crv)
}

// GenerateKey makes an Ed25519 key pair for the party running this code. The
// seed is the private key (32 bytes): it never leaves its holder.
func GenerateKey() (seed []byte, public JWK, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, JWK{}, err
	}
	return priv.Seed(), PublicOf(pub), nil
}

// PublicOf is the JWK of an Ed25519 public key.
func PublicOf(pub ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(pub)}
}

// PublicOfSeed is the public JWK of an Ed25519 seed.
func PublicOfSeed(seed []byte) (JWK, error) {
	if len(seed) != ed25519.SeedSize {
		return JWK{}, errors.New("an Ed25519 seed is 32 bytes")
	}
	return PublicOf(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)), nil
}

// SealEntry is one entry of the "signatures" list of seals.json.
type SealEntry struct {
	Protected string          `json:"protected"`
	Signature string          `json:"signature"`
	Header    json.RawMessage `json:"header,omitempty"`
}

// protectedHeader is what a seal covers besides the payload, in the order it is written.
type protectedHeader struct {
	Alg  string `json:"alg"`
	Typ  string `json:"typ"`
	Kid  string `json:"kid"`
	JWK  JWK    `json:"jwk"`
	Kind string `json:"aosKind"`
	Role string `json:"aosRole"`
}

// SealInput gives what the holder of a key signs to seal a payload (the bytes
// of segment.json): the protected header, written from the public key alone,
// and the JWS signing input, ASCII, that the private key signs as it is. kind
// is "seal" for a legal person and "signature" for a natural person; role says
// in what capacity ("issuer").
func SealInput(payload []byte, public JWK, kind, role string) (protected string, input []byte, err error) {
	alg, err := algorithmOf(public)
	if err != nil {
		return "", nil, err
	}
	kid, err := KeyID(public)
	if err != nil {
		return "", nil, err
	}
	head, err := json.Marshal(protectedHeader{Alg: alg, Typ: SealType, Kid: kid, JWK: JWK{Kty: public.Kty, Crv: public.Crv, X: public.X, Y: public.Y}, Kind: kind, Role: role})
	if err != nil {
		return "", nil, err
	}
	protected = b64.EncodeToString(head)
	return protected, []byte(protected + "." + b64.EncodeToString(payload)), nil
}

// Seal seals a payload with an Ed25519 seed, for a party that holds its own key.
func Seal(payload, seed []byte, kind, role string) (SealEntry, error) {
	jwk, err := PublicOfSeed(seed)
	if err != nil {
		return SealEntry{}, err
	}
	protected, input, err := SealInput(payload, jwk, kind, role)
	if err != nil {
		return SealEntry{}, err
	}
	return SealEntry{Protected: protected, Signature: b64.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), input))}, nil
}

// signedBy says whether a signature over some bytes was made with the private
// half of a public key, by the one algorithm that key allows. why says what is
// wrong with the key when it is the key that is wrong.
func signedBy(public JWK, input, signature []byte) (ok bool, why string) {
	alg, err := algorithmOf(public)
	if err != nil {
		return false, err.Error()
	}
	switch alg {
	case "EdDSA":
		pub, err := b64.DecodeString(public.X)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return false, "the key is not an Ed25519 public key"
		}
		return len(signature) == ed25519.SignatureSize && ed25519.Verify(ed25519.PublicKey(pub), input, signature), ""
	case "ES256":
		x, errX := b64.DecodeString(public.X)
		y, errY := b64.DecodeString(public.Y)
		if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
			return false, "the key is not a P-256 public key"
		}
		pub := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) { //nolint:staticcheck // the point of a key read from outside must be checked
			return false, "the key is not a point of P-256"
		}
		if len(signature) != 64 {
			return false, ""
		}
		sum := sha256.Sum256(input)
		return ecdsa.Verify(&pub, sum[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])), ""
	}
	return false, ""
}

// SignedBy says whether a signature over some bytes was made with the private
// half of a public key, under the algorithm named, which must be the one that
// key allows: it is never left to what is being read.
func SignedBy(public JWK, alg string, input, signature []byte) bool {
	if of, err := algorithmOf(public); err != nil || of != alg {
		return false
	}
	ok, _ := signedBy(public, input, signature)
	return ok
}

// ValidPublic says what is wrong with a public key as a key to seal with; ""
// when nothing is: one of the two kinds the standard allows, whole, and for
// P-256 a point of the curve.
func ValidPublic(public JWK) string {
	if _, err := algorithmOf(public); err != nil {
		return err.Error()
	}
	_, why := signedBy(public, nil, nil)
	return why
}

// ProofType is the "typ" of a proof of possession.
const ProofType = "aos-proof+jws"

// CheckProof checks that whoever sent a public key holds its private half: a
// JWS in compact serialization over a challenge the checker gave (AOS Trust,
// 5.2). The header must name this key and its algorithm, the payload must be
// this challenge, and the signature must be the key's. why says what is wrong.
func CheckProof(proof string, public JWK, challenge string) (valid bool, why string) {
	parts := strings.Split(strings.TrimSpace(proof), ".")
	if len(parts) != 3 {
		return false, "a proof has three parts separated by dots"
	}
	raw, err := b64.DecodeString(parts[0])
	if err != nil || jsonProblem(raw) != "" {
		return false, "the header is not JSON"
	}
	fields := members(raw)
	if fields == nil {
		return false, "the header is not JSON"
	}
	if typ, _ := textOf(fields, "typ"); typ != ProofType {
		return false, fmt.Sprintf("type %q is not %s", typ, ProofType)
	}
	alg, err := algorithmOf(public)
	if err != nil {
		return false, err.Error()
	}
	if got, _ := textOf(fields, "alg"); got != alg {
		return false, "the algorithm is not the one of the key"
	}
	if _, has := fields["crit"]; has {
		return false, "critical header parameters are not understood"
	}
	kid, err := KeyID(public)
	if err != nil {
		return false, err.Error()
	}
	if got, _ := textOf(fields, "kid"); got != kid {
		return false, "the proof names another key"
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil || string(payload) != challenge {
		return false, "the proof is not over this challenge"
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return false, "the signature is not base64url"
	}
	ok, why := signedBy(public, []byte(parts[0]+"."+parts[1]), signature)
	if !ok {
		if why == "" {
			why = "the signature does not match"
		}
		return false, why
	}
	return true, ""
}

// Prove answers a challenge with an Ed25519 seed, for a party that holds its own key.
func Prove(challenge string, seed []byte) (string, error) {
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
	}{"EdDSA", ProofType, kid})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(head) + "." + b64.EncodeToString([]byte(challenge))
	return input + "." + b64.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(input))), nil
}

// SealCheck is what cryptography says of one seal: this payload was sealed by
// the holder of this key, or why not. Who holds the key is another question.
type SealCheck struct {
	KeyID     string
	Algorithm string
	Kind      string
	Role      string
	JWK       *JWK
	Valid     bool
	Why       string
}

// CheckSeal checks one seal against a payload, by the eight steps of the
// specification (AOS Seals, section 4), in their order. Nothing is assumed in
// place of the seal: one that does not say its kind and its role is refused.
func CheckSeal(payload []byte, entry SealEntry) SealCheck {
	bad := func(c SealCheck, format string, args ...any) SealCheck {
		c.Valid, c.Why = false, fmt.Sprintf(format, args...)
		return c
	}
	// 1. the protected header is a JSON object, and holds no member twice
	raw, err := b64.DecodeString(entry.Protected)
	if err != nil {
		return bad(SealCheck{}, "the protected header is not readable: not base64url")
	}
	if problem := jsonProblem(raw); problem != "" {
		return bad(SealCheck{}, "the protected header is not readable: %s", problem)
	}
	fields := members(raw)
	if fields == nil {
		return bad(SealCheck{}, "the protected header is not readable: not an object")
	}
	text := func(name string) string {
		s, _ := textOf(fields, name)
		return s
	}
	c := SealCheck{KeyID: text("kid"), Algorithm: text("alg"), Kind: text("aosKind"), Role: text("aosRole")}
	// 2. a seal says what it is and in what capacity: nothing is assumed for it
	if kind, ok := textOf(fields, "aosKind"); !ok || (kind != "seal" && kind != "signature") {
		return bad(c, `"aosKind" must be "seal" or "signature"`)
	}
	if role, ok := textOf(fields, "aosRole"); !ok || role == "" {
		return bad(c, `"aosRole" is missing`)
	}
	if typ := text("typ"); typ != SealType {
		return bad(c, "type %q is not %s", typ, SealType)
	}
	// 3. the algorithm is one of a closed list: never "none", never chosen by the key alone
	if c.Algorithm != "EdDSA" && c.Algorithm != "ES256" {
		return bad(c, "algorithm %q is not allowed", c.Algorithm)
	}
	// 4. no critical parameter is understood
	if _, has := fields["crit"]; has {
		return bad(c, "critical header parameters are not understood")
	}
	// 5. the public key, and only the public key
	key := members(fields["jwk"])
	if key == nil {
		return bad(c, "the header must carry the public key, and only the public key")
	}
	if _, private := key["d"]; private {
		return bad(c, "the header must carry the public key, and only the public key")
	}
	var jwk JWK
	jwk.Kty, _ = textOf(key, "kty")
	jwk.Crv, _ = textOf(key, "crv")
	jwk.X, _ = textOf(key, "x")
	jwk.Y, _ = textOf(key, "y")
	c.JWK = &jwk
	// 6. the algorithm is the one of the key
	alg, err := algorithmOf(jwk)
	if err != nil {
		return bad(c, "%v", err)
	}
	if alg != c.Algorithm {
		return bad(c, "the algorithm is not the one of the key")
	}
	// 7. the key identifier is the thumbprint of the key
	if kid, err := KeyID(jwk); err != nil || kid != c.KeyID {
		return bad(c, "the key identifier is not the thumbprint of the key")
	}
	// 8. the signature, over the JWS input built from the bytes of segment.json
	signature, err := b64.DecodeString(entry.Signature)
	if err != nil {
		return bad(c, "the signature is not base64url")
	}
	ok, why := signedBy(jwk, []byte(entry.Protected+"."+b64.EncodeToString(payload)), signature)
	if why != "" {
		return bad(c, "%s", why)
	}
	if !ok {
		return bad(c, "the signature does not match the header of the segment")
	}
	c.Valid = true
	return c
}

// digestAlgorithm is the algorithm a digest names ("sha-256:…" → "sha-256").
func digestAlgorithm(d string) string {
	name, _, _ := strings.Cut(d, ":")
	return name
}
