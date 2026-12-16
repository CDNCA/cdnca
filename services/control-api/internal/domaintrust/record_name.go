package domaintrust

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// ASCIIRecordName converts Unicode labels while preserving DNS-only labels
// such as _acme-challenge. Callers still validate the resulting record name.
func ASCIIRecordName(raw string) string {
	for i := 0; i < len(raw); i++ {
		if raw[i] < utf8.RuneSelf {
			continue
		}
		labels := strings.Split(raw, ".")
		for j, label := range labels {
			if len(label) == utf8.RuneCountInString(label) {
				continue
			}
			ascii, err := idna.Lookup.ToASCII(label)
			if err != nil || ascii == "" || strings.Contains(ascii, ".") {
				return ""
			}
			labels[j] = ascii
		}
		return strings.Join(labels, ".")
	}
	return raw
}
