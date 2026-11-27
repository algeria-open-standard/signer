package aos

import (
	"fmt"
	"strings"
)

// Who holds a key (AOS Trust, section 2). Cryptography says that a segment
// was sealed by the holder of a key; it does not say who that holder is. That
// comes from outside the file. This package knows one source: a trust store,
// which the verifier builds and is responsible for. How a key got into it is
// recorded and reported, never judged here.

// TrustKey is one key of a trust store.
type TrustKey struct {
	KID    string `json:"kid"`
	JWK    *JWK   `json:"jwk,omitempty"`
	Holder Party  `json:"holder"`
	// Source: direct, domain, registry or certificate.
	Source           string `json:"source,omitempty"`
	ValidFrom        string `json:"validFrom,omitempty"`
	ValidUntil       string `json:"validUntil,omitempty"`
	RevokedAt        string `json:"revokedAt,omitempty"`
	RevocationReason string `json:"revocationReason,omitempty"`
}

// levels are the trust levels, from the weakest to the strongest evidence of origin.
var levels = map[string]string{"direct": "T1", "domain": "T2", "registry": "T3", "certificate": "T4"}

// Origin is what the trust store says of the key of a seal.
type Origin struct {
	Level string `json:"level"`
	// Status: unknown-key, trusted, holder-mismatch, outside-validity, revoked.
	Status string `json:"status"`
	Holder *Party `json:"holder,omitempty"`
	Source string `json:"source,omitempty"`
	Why    string `json:"why,omitempty"`
}

// sameIdentifier: two identifiers are the same number when their schemes are
// equal and their values are, spaces and case set aside (AOS Trust, 2.1).
func sameIdentifier(a, b Identifier) bool {
	bare := func(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), "")) }
	return a.Scheme == b.Scheme && bare(a.Value) == bare(b.Value)
}

// Resolve looks a sealing key up in the trust store and checks it against the
// issuer the segment names and the date the segment gives.
func Resolve(check SealCheck, header *Header, trust []TrustKey) Origin {
	var entry *TrustKey
	for i := range trust {
		if trust[i].KID == check.KeyID {
			entry = &trust[i]
			break
		}
	}
	if entry == nil {
		return Origin{Level: "T0", Status: "unknown-key", Why: "the verifier does not know this key: the seal proves that the segment was not altered, not who made it"}
	}
	source := entry.Source
	if source == "" {
		source = "direct"
	}
	level, known := levels[source]
	if !known {
		level = "T1"
	}
	holder := entry.Holder
	out := Origin{Level: level, Source: source, Holder: &holder}
	// the issuer named in the segment must be the holder of the key: one identifier in common, none in conflict.
	// A conflict is an identifier of the same scheme with another value, even when another pair agrees.
	shared, conflict := false, false
	for _, c := range header.Issuer.Identifiers {
		for _, k := range entry.Holder.Identifiers {
			if sameIdentifier(c, k) {
				shared = true
			} else if c.Scheme == k.Scheme {
				conflict = true
			}
		}
	}
	if !shared || conflict {
		name := entry.Holder.Name
		if name == "" {
			name = "another party"
		}
		out.Status, out.Why = "holder-mismatch", fmt.Sprintf("this key belongs to %s, not to the issuer the segment names", name)
		return out
	}
	// the date is the one the sealer wrote: it is evidence only as far as the sealer is believed
	at := parseTime(header.CreatedAt)
	if entry.RevokedAt != "" && !at.Before(parseTime(entry.RevokedAt)) {
		out.Status, out.Why = "revoked", "the key was revoked on "+entry.RevokedAt
		if entry.RevocationReason != "" {
			out.Why += " (" + entry.RevocationReason + ")"
		}
		return out
	}
	if (entry.ValidFrom != "" && at.Before(parseTime(entry.ValidFrom))) || (entry.ValidUntil != "" && at.After(parseTime(entry.ValidUntil))) {
		out.Status, out.Why = "outside-validity", "the segment is dated outside the validity of the key"
		return out
	}
	out.Status = "trusted"
	if entry.RevokedAt != "" {
		out.Why = "sealed before the key was revoked on " + entry.RevokedAt + ": the date of the segment is the sealer's word"
	}
	return out
}
