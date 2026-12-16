package domaintrust

import "testing"

func TestSearchTerm(t *testing.T) {
	for raw, want := range map[string]string{
		"例子.测试": "xn--fsqu00a.xn--0zwm56d", "*.例子。测试.": "*.xn--fsqu00a.xn--0zwm56d",
		"例子": "xn--fsqu00a", "Xn--Fsqu00a.TEST.": "xn--fsqu00a.test",
		"123": "123", "Exa-": "exa-", ".TEST": ".test", "": "", ".": ".",
		"\u00ad": "\u00ad", "例子..测试": "例子..测试", "例子/测试": "例子/测试",
	} {
		if got := SearchTerm(raw); got != want || SearchTerm(got) != want {
			t.Errorf("SearchTerm(%q) = %q, want %q", raw, got, want)
		}
	}
}

func BenchmarkSearchTerm(b *testing.B) {
	for _, term := range []string{"site.example.com", "例子.测试"} {
		b.Run(term, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				SearchTerm(term)
			}
		})
	}
}
