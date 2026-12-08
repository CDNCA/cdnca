package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cdnca/cdnca/agents/edge-agent/internal/deployment"
	"github.com/cdnca/cdnca/agents/edge-agent/internal/updater"
)

func TestDynamicRoutingNodePointersActualEmptySetAndScopeCardinality(t *testing.T) {
	manager := &dynamicRoutingManager{root: t.TempDir()}
	empty := sha256.Sum256(nil)
	emptyDigest := hex.EncodeToString(empty[:])
	if got, err := manager.NodePointers(); err != nil || got.CurrentDigest != emptyDigest || got.PreviousDigest != emptyDigest {
		t.Fatalf("empty directory pointers = %+v, %v; want actual empty-set digest %s", got, err, emptyDigest)
	}
	if entries, err := os.ReadDir(manager.root); err != nil || len(entries) != 0 {
		t.Fatalf("empty-set inspection wrote state: %v, %v", entries, err)
	}
	current := strings.Repeat("a", 64)
	previous := strings.Repeat("b", 64)
	if err := manager.save(drainScopeTwo, dynamicRoutingScope{Current: &dynamicRoutingRelease{
		ConfigVersionID: "current-two", RootSHA256: current}}); err != nil {
		t.Fatal(err)
	}
	one, err := manager.NodePointers()
	if err != nil || one != (deployment.Pointers{Current: "current-two", CurrentDigest: current}) {
		t.Fatalf("single scope changed its original pointer semantics: %+v, %v", one, err)
	}
	if err := manager.save(drainScope, dynamicRoutingScope{
		Current:  &dynamicRoutingRelease{ConfigVersionID: "current-one", RootSHA256: current},
		Previous: &dynamicRoutingRelease{ConfigVersionID: "previous-one", RootSHA256: previous},
	}); err != nil {
		t.Fatal(err)
	}
	currentSet := sha256.Sum256([]byte(drainScope + " " + current + "\n" + drainScopeTwo + " " + current + "\n"))
	previousSet := sha256.Sum256([]byte(drainScope + " " + previous + "\n" + drainScopeTwo + " " + current + "\n"))
	two, err := manager.NodePointers()
	if err != nil || two.CurrentDigest != hex.EncodeToString(currentSet[:]) || two.PreviousDigest != hex.EncodeToString(previousSet[:]) {
		t.Fatalf("multiple scopes changed sorted aggregate/fallback semantics: %+v, %v", two, err)
	}
	// A real removal leaves the remaining active scope, not the empty set.
	if err := os.Remove(manager.scopePath(drainScope)); err != nil {
		t.Fatal(err)
	}
	if got, err := manager.NodePointers(); err != nil || got != one || got.CurrentDigest == emptyDigest {
		t.Fatalf("partially removed scope set = %+v, %v", got, err)
	}
	// An inactive scope journal does not create a serving configuration.
	if err := manager.save(drainScope, dynamicRoutingScope{}); err != nil {
		t.Fatal(err)
	}
	if got, err := manager.NodePointers(); err != nil || got != one {
		t.Fatalf("inactive scope changed active set = %+v, %v", got, err)
	}
	if err := os.Remove(manager.scopePath(drainScopeTwo)); err != nil {
		t.Fatal(err)
	}
	if got, err := manager.NodePointers(); err != nil || got.CurrentDigest != emptyDigest || got.PreviousDigest != emptyDigest {
		t.Fatalf("inactive-only journal changed empty serving set = %+v, %v", got, err)
	}
}

func TestDynamicRoutingNodePointersFailsClosedOnScopeReadErrors(t *testing.T) {
	for _, name := range []string{"missing root", "root is file", "corrupt only", "corrupt with active", "truncated after active", "scope is directory", "unreadable root", "unreadable scope"} {
		t.Run(name, func(t *testing.T) {
			manager := &dynamicRoutingManager{root: filepath.Join(t.TempDir(), "scopes")}
			if err := os.Mkdir(manager.root, 0o700); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "missing root", "root is file":
				if err := os.Remove(manager.root); err != nil {
					t.Fatal(err)
				}
				if name == "root is file" {
					if err := os.WriteFile(manager.root, []byte("not a directory"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			case "scope is directory":
				if err := os.Mkdir(manager.scopePath(drainScope), 0o700); err != nil {
					t.Fatal(err)
				}
			case "unreadable root", "unreadable scope":
				if os.Geteuid() == 0 {
					t.Skip("permission rejection requires an unprivileged test process")
				}
				path := manager.root
				if name == "unreadable scope" {
					if err := manager.save(drainScope, dynamicRoutingScope{}); err != nil {
						t.Fatal(err)
					}
					path = manager.scopePath(drainScope)
				}
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
			default:
				if name != "corrupt only" {
					if err := manager.save(drainScopeTwo, dynamicRoutingScope{Current: &dynamicRoutingRelease{RootSHA256: strings.Repeat("c", 64)}}); err != nil {
						t.Fatal(err)
					}
				}
				if name == "truncated after active" {
					if err := manager.save(drainScope, dynamicRoutingScope{Current: &dynamicRoutingRelease{RootSHA256: strings.Repeat("d", 64)}}); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(manager.scopePath(drainScope), []byte(`{"current":`), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if pointers, err := manager.NodePointers(); err == nil || pointers != (deployment.Pointers{}) {
				t.Fatalf("unreadable scope state became valid configuration evidence: %+v, %v", pointers, err)
			}
		})
	}
}

func TestEmptyDynamicRoutingUpgradeEvidenceStillRequiresAllActiveChecks(t *testing.T) {
	expected := updater.ActivationReceipt{CurrentVersion: "1.0.56", InstallerTransactionID: "txn-empty-config"}
	for _, name := range []string{"healthy", "wrong current receipt", "untrusted current receipt", "native unhealthy", "wrong agent version"} {
		t.Run(name, func(t *testing.T) {
			manager := &dynamicRoutingManager{root: t.TempDir()}
			installer := upgradeProbeInstaller{current: expected}
			if name == "wrong current receipt" {
				installer.current.CurrentVersion = "1.0.55"
			}
			if name == "untrusted current receipt" {
				installer.err = updater.ErrInvalidReceipt
			}
			probe := upgradeReceiptProbe{installer: installer, deployment: nodePointers{manager},
				nativeRuntime: func() error {
					if name == "native unhealthy" {
						return updater.ErrHealth
					}
					return nil
				},
				runVersion: func(context.Context, string, ...string) ([]byte, error) {
					if name == "wrong agent version" {
						return []byte("{\"event\":\"version\",\"agent_version\":\"1.0.55\"}\n"), nil
					}
					return []byte("{\"event\":\"version\",\"agent_version\":\"1.0.56\"}\n"), nil
				},
			}
			evidence, err := probe.Evidence(context.Background(), expected, []string{"{artifact}", "--version"})
			if name != "healthy" {
				if !errors.Is(err, updater.ErrHealth) || evidence != (updater.ConfigProbeEvidence{}) {
					t.Fatalf("invalid active checks produced empty-config proof: %+v, %v", evidence, err)
				}
				return
			}
			empty := sha256.Sum256(nil)
			if err != nil || evidence.ActiveConfigSHA256 != hex.EncodeToString(empty[:]) || evidence.LastKnownGoodConfigSHA256 != hex.EncodeToString(empty[:]) {
				t.Fatalf("healthy empty-config evidence = %+v, %v", evidence, err)
			}
		})
	}
}
