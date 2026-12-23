package nativebackup

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type uncertainSystemd struct {
	*fakeSystemd
	unknown string
}

func (s uncertainSystemd) State(ctx context.Context, unit string) (UnitState, error) {
	if unit == s.unknown && len(s.calls) > 0 {
		return UnitState{}, errors.New("readback failed")
	}
	return s.fakeSystemd.State(ctx, unit)
}

func TestFreezeRestoresCurrentUnitAfterLostReply(t *testing.T) {
	for _, fail := range []string{"stop", "disable", "unknown"} {
		t.Run(fail, func(t *testing.T) {
			fake := newFakeSystemd(t)
			freezer := testFreezer(t, fake)
			unit := WriterUnits[1]
			if fail == "unknown" {
				freezer.Systemd = uncertainSystemd{fake, unit}
			}
			fake.fail[fail+" "+unit] = errors.New("lost reply")
			if fail != "disable" {
				fake.fail["stop "+unit] = errors.New("lost reply")
				fake.onStop = func(name string) {
					if name == unit {
						fake.states[name].Active = false
					}
				}
			}
			if _, err := freezer.Acquire(t.Context(), FreezeHold, "held"); !errors.Is(err, ErrFreezeFailed) {
				t.Fatalf("freeze %v", err)
			}
			current, err := freezer.Current()
			if err != nil || (current != nil) != (fail == "unknown") {
				t.Fatalf("freeze record after %s: %+v, %v", fail, current, err)
			}
			if !fake.states[WriterUnits[0]].Active || (fail != "unknown" && (!fake.states[unit].Active || !fake.states[unit].Enabled)) {
				t.Fatalf("writer left down: %v", fake.calls)
			}
		})
	}
}

func TestCleanTargetRequiresConfirmedStop(t *testing.T) {
	for _, failure := range []string{"unknown", "sticky"} {
		t.Run(failure, func(t *testing.T) {
			rig := newRig(t)
			bundle := rig.backupBundle()
			restorer := rig.restorer(nil)
			if _, err := restorer.Run(t.Context(), RestoreRequest{Bundle: bundle, Identity: rig.keys.Identity}); err != nil {
				t.Fatal(err)
			}
			unit := WriterUnits[1]
			if failure == "unknown" {
				rig.host.Systemd = uncertainSystemd{rig.systemd, unit}
			} else {
				rig.systemd.sticky[unit] = true
			}
			if err := restorer.CleanTarget(t.Context(), bundle); err == nil {
				t.Error("cleaned when a writer may still run")
			}
			if intent, err := restorer.readIntent(); err != nil || intent == nil || len(rig.restored) != len(ComponentOrder) {
				t.Fatalf("restore changed on unknown stop: %v", err)
			}
		})
	}
}

func TestRestoreReportsOnlyStartedUnits(t *testing.T) {
	rig := newRig(t)
	bundle := rig.backupBundle()
	for _, unit := range WriterUnits[1:] {
		writeFile(t, rig.host.Layout.Path("/etc/systemd/system/"+unit))
	}
	rig.systemd.fail["start "+WriterUnits[1]] = errors.New("start failed")
	got, err := rig.restorer(nil).Run(t.Context(), RestoreRequest{Bundle: bundle, Identity: rig.keys.Identity})
	if err == nil || len(got.Started) != 1 || got.Started[0] != WriterUnits[2] {
		t.Fatalf("started=%v err=%v", got.Started, err)
	}
	if _, err := rig.restorer(nil).Run(t.Context(), RestoreRequest{Bundle: bundle, Identity: rig.keys.Identity, Compensate: true}); err == nil || len(rig.restored) != len(ComponentOrder) {
		t.Fatal("retried over live data")
	}
}

func TestRetentionExcludesUnusableReplacements(t *testing.T) {
	for _, bad := range []string{"wrong-id", "missing", "corrupt"} {
		t.Run(bad, func(t *testing.T) {
			rig := newRig(t)
			agent := rig.agent(nil)
			root := rig.host.Layout.Path(BackupRoot)
			makeBackup := func() BackupResult {
				result, err := agent.Backuper.Run(t.Context(), BackupRequest{Reason: "manual", OutputDirectory: root})
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			oldest, latest := makeBackup(), makeBackup()
			part := filepath.Join(latest.Directory, latest.Manifest.Components[0].File)
			switch bad {
			case "wrong-id":
				data, err := os.ReadFile(filepath.Join(oldest.Directory, manifestFile))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(latest.Directory, manifestFile), data, 0600); err != nil {
					t.Fatal(err)
				}
			case "missing":
				if err := os.Remove(part); err != nil {
					t.Fatal(err)
				}
			case "corrupt":
				data, err := os.ReadFile(part)
				if err != nil {
					t.Fatal(err)
				}
				data[0] ^= 1
				if err := os.WriteFile(part, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			settings := DefaultSettings()
			settings.KeepLocal = 1
			_ = agent.retention(t.Context(), settings)
			if _, err := os.Stat(oldest.Directory); err != nil {
				t.Errorf("valid backup deleted: %v", err)
			}
			if bad == "wrong-id" {
				if err := agent.deleteBundle(t.Context(), settings, latest.BackupID); err == nil {
					t.Error("accepted deletion using a mismatched manifest")
				}
				if _, err := os.Stat(latest.Directory); err != nil {
					t.Errorf("wrong-id bundle disappeared: %v", err)
				}
			}
		})
	}
}

func TestLocalRetentionKeepsNewestVerifiedBundles(t *testing.T) {
	rig := newRig(t)
	agent := rig.agent(nil)
	root := rig.host.Layout.Path(BackupRoot)
	makeBackup := func() BackupResult {
		result, err := agent.Backuper.Run(t.Context(), BackupRequest{Reason: "manual", OutputDirectory: root})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	oldest, middle, newest := makeBackup(), makeBackup(), makeBackup()
	settings := DefaultSettings()
	settings.KeepLocal = 1
	if err := agent.retention(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	for _, removed := range []BackupResult{oldest, middle} {
		if _, err := os.Stat(removed.Directory); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("older bundle %s remains: %v", removed.BackupID, err)
		}
	}
	if _, err := os.Stat(newest.Directory); err != nil {
		t.Fatalf("newest verified bundle was removed: %v", err)
	}
}

type verifyDB struct {
	queries []string
	result  string
}

func (db *verifyDB) Run(_ context.Context, cmd Command) error {
	query := cmd.Args[len(cmd.Args)-1]
	db.queries = append(db.queries, query)
	answer := db.result
	if strings.Contains(query, "schema_migrations") {
		answer = "61"
	}
	_, err := cmd.Stdout.Write([]byte(answer + "\n"))
	return err
}
func TestVerifyRefusesUnknownNodeCounts(t *testing.T) {
	fixture := newTrustFixture(t, "CONTROL_VERSION=1.0.35\n")
	fixture.write(NativeRoot+"/current/release.manifest.json", `{"version":"1.0.35"}`, 0644)
	for _, counts := range []string{"", "bad,1", "0,1", "1,-1"} {
		db := &verifyDB{result: counts}
		host := &Host{Layout: fixture.layout, Exec: db, Database: DefaultDatabaseTarget()}
		verifier := Verifier{Host: host, HTTP: &http.Client{Transport: readyTransport{}}}
		if _, err := verifier.Verify(t.Context(), Manifest{Control: ControlFacts{Version: "1.0.35", SchemaVersion: 61}}, time.Now()); err == nil {
			t.Errorf("accepted invalid counts: %q", counts)
		}
	}
}

// The queries are executed on ephemeral rows; no persistent tables are used.
func TestVerifyMigrationNodeBindingPostgres(t *testing.T) {
	tools, socket := os.Getenv("PG_TOOLS_DIR"), os.Getenv("PGHOST")
	if tools == "" || !filepath.IsAbs(socket) {
		t.Skip("requires PG_TOOLS_DIR and a local PostgreSQL socket")
	}
	fixture := newTrustFixture(t, "CONTROL_VERSION=1.0.35\n")
	fixture.write(NativeRoot+"/current/release.manifest.json", `{"version":"1.0.35"}`, 0644)
	since := time.Date(2026, 12, 22, 17, 29, 23, 123456789, time.UTC)
	db := &verifyDB{result: "3,1"}
	host := &Host{Layout: fixture.layout, Exec: db, Database: DefaultDatabaseTarget()}
	verifier := Verifier{Host: host, HTTP: &http.Client{Transport: readyTransport{}}}
	if _, err := verifier.Verify(t.Context(), Manifest{Control: ControlFacts{Version: "1.0.35", SchemaVersion: 61}}, since); err != nil {
		t.Fatal(err)
	}
	stmt := `WITH nodes(id,admin_state) AS (VALUES (1,'active'),(2,'draining'),(3,'active'),(4,'disabled')),
 node_presence(node_id,status,last_seen_at) AS (VALUES
 (1,'online',timestamptz '2026-12-22 17:29:23.123456Z'),
 (2,'online',timestamptz '2026-12-22 17:29:23.123457Z'),
 (3,'offline',timestamptz '2026-12-22 17:29:23.123458Z'),
 (4,'online',timestamptz '2026-12-22 17:29:23.123459Z')) ` + db.queries[len(db.queries)-1]
	pg := &Host{Exec: OSExecutor{}, Database: DatabaseTarget{ToolsDir: tools, Env: []string{"PGHOST=" + socket, "PGUSER=" + os.Getenv("PGUSER"), "PGPORT=" + os.Getenv("PGPORT")}}}
	result, err := (postgresComponent{}).psql(t.Context(), pg, "postgres", stmt)
	t.Logf("active,online=%s", result)
	if err != nil || result != "3,1" {
		t.Fatalf("expected only draining node 2 to reconnect after freeze: %q %v", result, err)
	}
}

func TestMigrationWaitTimeoutDoesNotRepeatSetup(t *testing.T) {
	fixture := newTrustFixture(t, "CONTROL_VERSION=1.0.35\n")
	fixture.write(NativeRoot+"/current/release.manifest.json", `{"version":"1.0.35"}`, 0644)
	db := &verifyDB{result: "2,1"}
	host := &Host{Layout: fixture.layout, Exec: db, Database: DefaultDatabaseTarget()}
	verifier := Verifier{Host: host, HTTP: &http.Client{Transport: readyTransport{}}}
	manifest := Manifest{Control: ControlFacts{Version: "1.0.35", SchemaVersion: 61}}
	start := time.Now()
	report, err := verifier.VerifyWithWait(t.Context(), manifest, start, 15*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || report.ActiveNodes != 2 || report.OnlineNodes != 1 || len(db.queries) != 2 {
		t.Fatalf("timeout was not reported: %+v, queries=%d, err=%v", report, len(db.queries), err)
	}
	t.Logf("timeout elapsed=%s SQL=%d", time.Since(start), len(db.queries))
	if _, err := verifier.VerifyWithWait(t.Context(), manifest, start, 0); err != nil {
		t.Fatalf("no wait is allowed before DNS cutover: %v", err)
	}
	db.result = "2,2"
	if _, err := verifier.VerifyWithWait(t.Context(), manifest, start, time.Second); err != nil {
		t.Fatalf("all connected: %v", err)
	}
}

func TestMigrationVerifyRequiresMatchingRestore(t *testing.T) {
	rig := newRig(t)
	bundle := rig.backupBundle()
	restorer := rig.restorer(nil)
	if err := restorer.CheckRestored(bundle.Manifest.BackupID); err == nil {
		t.Fatal("unrestored host accepted")
	}
	if _, err := restorer.Run(t.Context(), RestoreRequest{Bundle: bundle, Identity: rig.keys.Identity}); err != nil {
		t.Fatal(err)
	}
	if err := restorer.CheckRestored(bundle.Manifest.BackupID); err != nil {
		t.Fatal(err)
	}
	if err := restorer.CheckRestored(NewBackupID(rig.now())); err == nil {
		t.Fatal("different backup accepted")
	}
}

func TestMigrationBrotliRequiredBeforeFreeze(t *testing.T) {
	rig, remote, migrator := migrationRig(t)
	if err := os.WriteFile(rig.host.Layout.Path(ConfigDirectory+"/nginx.conf"), []byte("load_module /usr/lib/nginx/modules/ngx_http_brotli_static_module.so;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	remote.failing = "test -f"
	if _, err := migrator.Migrate(t.Context(), testTarget, func(string) {}); err == nil || len(rig.systemd.calls) != 0 {
		t.Fatalf("target missing nginx module, migration err=%v writers=%v", err, rig.systemd.calls)
	}
}

func TestRemoteRetentionRequiresPublishedCompleteBundle(t *testing.T) {
	rig := newRig(t)
	ctx := t.Context()
	agent := rig.agent(nil)
	host, port, fp := sftpServer(t, "fixture")
	target := Target{Name: "nas", Enabled: true, Kind: "sftp", Host: host, Port: port, Username: "backup", RemoteDir: filepath.Join(t.TempDir(), "remote"), HostKeySHA256: fp, Password: "fixture"}
	agent.Storage = func(target Target) (Storage, error) { return openStorage(target, dialOptions{allowLoopback: true}) }
	settings := DefaultSettings()
	settings.KeepRemote = 1
	settings.Targets = []Target{target}
	storage, err := agent.Storage(target)
	if err != nil {
		t.Fatal(err)
	}
	defer storage.Close()
	oldest, latest := rig.backupBundle(), rig.backupBundle()
	if err := Upload(ctx, storage, oldest); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(target.RemoteDir, oldest.Manifest.BackupID)
	newest := filepath.Join(target.RemoteDir, latest.Manifest.BackupID)
	if err := os.Mkdir(newest, 0700); err != nil {
		t.Fatal(err)
	}
	_ = agent.retention(ctx, settings)
	if _, err := os.Stat(old); err != nil {
		t.Fatal("unpublished upload evicted last good copy")
	}
	if err := uploadFile(ctx, storage, latest.Directory, latest.Manifest.BackupID, manifestFile); err != nil {
		t.Fatal(err)
	}
	_ = agent.retention(ctx, settings)
	if _, err := os.Stat(old); err != nil {
		t.Fatal("manifest alone evicted last good copy")
	}
	if err := Upload(ctx, storage, latest); err != nil {
		t.Fatal(err)
	}
	if err := agent.retention(ctx, settings); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old copy should expire after verified replacement: %v", err)
	}
}
