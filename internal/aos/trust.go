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
// issuer the segment names and the time of the seal (AOS Trust, 3.1). when is
// what is known of when the seal was made: proven, when a directory the
// verifier believes witnessed it, or declared, when there is only the date the
// segment gives.
func Resolve(check SealCheck, header *Header, trust []TrustKey, when SealTime) Origin {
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
	proven := when.Status == "proven"
	at := parseTime(when.At)
	because := ""
	if entry.RevocationReason != "" {
		because = " (" + entry.RevocationReason + ")"
	}
	if entry.RevokedAt != "" {
		// a revoked key is the one case where a declared date is worth nothing: whoever took the key writes the date they like
		if !proven {
			out.Status, out.Why = "revoked", fmt.Sprintf("the key was revoked on %s%s, and nothing proves that this seal was made before: the date of the segment is only what its sealer wrote", entry.RevokedAt, because)
			return out
		}
		if !at.Before(parseTime(entry.RevokedAt)) {
			out.Status, out.Why = "revoked", fmt.Sprintf("the key was revoked on %s%s, and this seal was witnessed on %s, not before", entry.RevokedAt, because, when.At)
			return out
		}
	}
	if (entry.ValidFrom != "" && at.Before(parseTime(entry.ValidFrom))) || (entry.ValidUntil != "" && at.After(parseTime(entry.ValidUntil))) {
		out.Status, out.Why = "outside-validity", "the segment is dated outside the validity of the key"
		if proven {
			out.Why = fmt.Sprintf("this seal was witnessed on %s, outside the validity of the key", when.At)
		}
		return out
	}
	out.Status = "trusted"
	switch {
	case entry.RevokedAt != "":
		by := "a directory"
		if when.By != nil && when.By.Name != "" {
			by = when.By.Name
		}
		out.Why = fmt.Sprintf("the key was revoked on %s%s; %s witnessed this seal on %s, before", entry.RevokedAt, because, by, when.At)
	case entry.ValidUntil != "" && !proven:
		// a key that has an end: the declared date places the seal before it, and that date is its issuer's word
		out.Why = fmt.Sprintf("this key has an end of validity (%s): that the seal was made before it is the word of the issuer, whose date nothing proves", entry.ValidUntil)
	}
	return out
}
