package core

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/algeria-open-standard/signer/internal/aos"
)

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

// askDirectory asks a key directory about one key (AOS Trust, section 5): the
// answer is sealed by the directory with the key it publishes, and is believed
// only when that seal holds. Only the identifier of the key is sent. A key the
// directory does not hold gives nil.
func askDirectory(directory, kid string) (*aos.TrustKey, error) {
	var own struct {
		KID string  `json:"kid"`
		JWK aos.JWK `json:"jwk"`
	}
	if status, err := fetch(directory+"/.well-known/aos/directory-key.json", &own); err != nil || status != http.StatusOK {
		return nil, errors.New("directory")
	}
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
		return nil, errors.New("directory")
	}
	b64 := base64.RawURLEncoding
	sig := answer.Signatures[0]
	var head struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		KID string `json:"kid"`
	}
	raw, err := b64.DecodeString(sig.Protected)
	if err != nil || json.Unmarshal(raw, &head) != nil || head.Typ != "aos-directory+jws" || head.Alg != "EdDSA" || head.KID != own.KID {
		return nil, errors.New("directory")
	}
	public, err := b64.DecodeString(own.JWK.X)
	signature, err2 := b64.DecodeString(sig.Signature)
	if err != nil || err2 != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, []byte(sig.Protected+"."+answer.Payload), signature) {
		return nil, errors.New("directory")
	}
	payload, err := b64.DecodeString(answer.Payload)
	if err != nil {
		return nil, errors.New("directory")
	}
	var key aos.TrustKey
	if err := json.Unmarshal(payload, &key); err != nil || key.KID != kid {
		return nil, errors.New("directory")
	}
	return &key, nil
}
