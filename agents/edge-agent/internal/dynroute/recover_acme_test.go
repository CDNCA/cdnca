package dynroute

import (
	"errors"
	"os"
	"testing"
)

func TestACMEUpgradeReadsOnlyCommittedConfiguration(t *testing.T) {
	r := &Runtime{config: Config{SharedRoot: t.TempDir(), ACMEOverlayRoot: "/srv/acme"}}
	r.state.Generation = 1
	if err := r.upgradeACMEHTTP01(t.Context(), 1); err != nil {
		t.Fatalf("no committed skeleton: %v", err)
	}
	r.state.Skeleton = skeletonDigest([]byte("old routes"))
	if err := r.upgradeACMEHTTP01(t.Context(), 2); err != nil {
		t.Fatalf("another generation: %v", err)
	}
	if err := r.upgradeACMEHTTP01(t.Context(), 1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing committed configuration reported as a successful upgrade: %v", err)
	}
}
