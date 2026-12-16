package domaintrust

import (
	"strings"

	"golang.org/x/net/idna"
)

// SearchTerm converts a DNS search term once, before filtering. Keep unmatched
// fragments literal so invalid IDNA never clears a filter. Not for validation.
func SearchTerm(term string) string {
	for i := 0; i < len(term); i++ {
		if term[i] < 128 {
			continue
		}
		base := strings.TrimPrefix(term, "*.")
		ascii, err := idna.Lookup.ToASCII(base)
		if err != nil || ascii == "" || strings.HasPrefix(ascii, ".") || strings.Contains(ascii, "..") {
			return strings.ToLower(term)
		}
		term = term[:len(term)-len(base)] + ascii
		break
	}
	if name, ok := strings.CutSuffix(term, "."); ok && strings.Contains(name, ".") && !strings.HasSuffix(name, ".") {
		term = name
	}
	return strings.ToLower(term)
}
