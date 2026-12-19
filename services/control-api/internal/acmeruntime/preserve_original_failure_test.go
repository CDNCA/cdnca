package acmeruntime

import "testing"

func strptr(s string) *string { return &s }

// #9: a later cleanup failure must not overwrite the original publish
// failure code/reason across retries.
func TestPreserveOriginalFailure(t *testing.T) {
	code, reason := preserveOriginalFailure(
		strptr("acme_challenge_publish_failed"), strptr("dns01|credentials|example.test|_acme-challenge.example.test"),
		"acme_challenge_cleanup_failed", "")
	if code != "acme_challenge_publish_failed" || reason != "dns01|credentials|example.test|_acme-challenge.example.test" {
		t.Fatalf("got %q %q", code, reason)
	}
	// Stock order: original already lost, cleanup keeps its own code and
	// any stored reason.
	code, reason = preserveOriginalFailure(
		strptr("acme_challenge_cleanup_failed"), strptr("dns01|credentials|example.test|_acme-challenge.example.test"),
		"acme_challenge_cleanup_failed", "")
	if code != "acme_challenge_cleanup_failed" || reason == "" {
		t.Fatalf("got %q %q", code, reason)
	}
	// Non-cleanup failures always replace.
	code, _ = preserveOriginalFailure(strptr("acme_challenge_publish_failed"), nil,
		"acme_authorization_invalid", "")
	if code != "acme_authorization_invalid" {
		t.Fatalf("got %q", code)
	}
}
