package dnsacme

import "testing"

func TestIDNZoneAndCertificateDomains(t *testing.T) {
	const apex = "xn--fsqu00a.xn--0zwm56d"
	if got, err := normalizeHostname("例子.测试.", false); err != nil || got != apex {
		t.Errorf("IDN zone = %q, %v", got, err)
	}
	if names, wildcard, err := normalizeDomains([]string{"*.例子.测试", "WWW.例子.测试."}); err != nil ||
		!wildcard || len(names) != 2 || names[0] != "*."+apex || names[1] != "www."+apex {
		t.Errorf("IDN SANs = %v, %t, %v", names, wildcard, err)
	}
	if _, _, err := normalizeDomains([]string{"例子.测试", apex}); err == nil {
		t.Fatal("duplicate IDN SANs were accepted")
	}
	for _, name := range []string{"*.例子.测试", "例子..测试", "https://例子.测试", "例子.测试/abc", "例子.测试..", "例子.\u200d测试"} {
		if got, err := normalizeHostname(name, false); err == nil {
			t.Errorf("invalid zone %q accepted as %q", name, got)
		}
	}
}

func TestIDNManualOwnerAndTarget(t *testing.T) {
	name, kind, content := "_verify.例子", "CNAME", "WWW.例子.测试."
	if err := normalizeRecord(&name, &kind, &content, 300); err != nil || name != "_verify.xn--fsqu00a" || content != "www.xn--fsqu00a.xn--0zwm56d" {
		t.Fatalf("%s %s %v", name, content, err)
	}
	for _, raw := range []string{"例子..测试", "例子/测试", "\u200d例子", "例子.测试.."} {
		if err := normalizeRecord(&raw, &kind, &content, 300); err == nil {
			t.Errorf("invalid owner accepted: %q", raw)
		}
	}
}
