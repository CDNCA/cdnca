package eventspool

import (
	"os"
	"path/filepath"
	"testing"
)

func BenchmarkIdleL4Tail(b *testing.B) {
	root, err := filepath.EvalSymlinks(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(root, "l4.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		b.Fatal(err)
	}
	tail, err := NewTailer(TailConfig{SourcePath: path, StateDir: filepath.Join(root, "state"),
		Identity: TrustedIdentity{EnrollmentNodeID: nodeOne, TenantID: tenantOne, SiteID: siteOne,
			StreamID: siteOne, ListenerID: siteOne, ConfigVersionID: siteOne, ConfigRevision: 1},
		EventType: EventL4Session, MaxLineBytes: 64 << 10, MaxBatchEvents: 100, MaxQuarantineBytes: 1 << 20})
	if err != nil {
		b.Fatal(err)
	}
	sink := &Spool{}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := tail.TailOnce(b.Context(), sink); err != nil {
			b.Fatal(err)
		}
	}
}
