package aos

import (
	"embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// The vocabularies of the standard that may grow (common building blocks,
// design rule 6). A code such a vocabulary does not hold is said, with the
// warning "code-unknown", and the file is never refused for it: this reader
// may be older than the code. A code written x-… is the writer's own and is
// never reported.
//
// The files are copies of the standard's, refreshed by scripts/vectors.sh.

//go:embed vocab/*.json
var vocabFiles embed.FS

// The vocabularies of .hr this reader checks codes against, named as the
// standard names them.
const (
	vocabPayElements   = "formats/hr/vocab/pay-elements.json"
	vocabDocumentKinds = "formats/hr/vocab/document-kinds.json"
)

var vocabCopies = map[string]string{
	vocabPayElements:   "vocab/hr-pay-elements.json",
	vocabDocumentKinds: "vocab/hr-document-kinds.json",
}

var (
	vocabMu     sync.Mutex
	vocabLoaded = map[string]map[string]bool{}
)

// vocabulary gives the codes of a vocabulary of the standard, by the path the
// standard gives its file.
func vocabulary(file string) map[string]bool {
	vocabMu.Lock()
	defer vocabMu.Unlock()
	if codes, ok := vocabLoaded[file]; ok {
		return codes
	}
	codes := map[string]bool{}
	if raw, err := vocabFiles.ReadFile(vocabCopies[file]); err == nil {
		var v struct {
			Codes []struct {
				Code string `json:"code"`
			} `json:"codes"`
		}
		if json.Unmarshal(raw, &v) == nil {
			for _, c := range v.Codes {
				codes[c.Code] = true
			}
		}
	}
	vocabLoaded[file] = codes
	return codes
}

// unknownCode gives the finding for a code that a vocabulary does not hold,
// or nothing: for a code of the vocabulary, a code of the writer's own (x-…),
// or no code at all.
func unknownCode(code, file, where string, segment int, path string) []Finding {
	if code == "" || strings.HasPrefix(code, "x-") || vocabulary(file)[code] {
		return nil
	}
	return []Finding{{Level: "warning", Code: "code-unknown", Message: fmt.Sprintf("%s: %q is not a code of %s that this reader knows; it is kept as it is", where, code, file), Segment: segment, Path: path}}
}
