//go:build integration && !windows

package controlplaneupgrade

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestNativeMigrationRealPostgresBackupMigrateRestore drives the production
// nativePGTools and the real `control-api migrate` against a temporary,
// installer-shaped database: the control role owns the database and public,
// the three NOLOGIN runtime roles exist, and the ledger sits two or three
// versions below the embedded head. Both paths share the initial bootstrap
// but independently back up, migrate, restore, replay and migrate again.
func TestNativeMigrationRealPostgresBackupMigrateRestore(t *testing.T) {
	admin := os.Getenv("TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	tools := nativePGTools{directory: os.Getenv("CDNCA_TEST_PG_TOOLS_DIR")}
	if tools.directory == "" {
		tools.directory = "/usr/bin"
	}
	if _, err := os.Stat(tools.tool("pg_dump")); err != nil {
		t.Skipf("pg_dump not found in %s", tools.directory)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	work := t.TempDir()
	binary := filepath.Join(work, "control-api")
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/control-api")
	build.Dir = filepath.Join("..", "..")
	if err := build.Run(); err != nil {
		t.Fatal("build control-api failed")
	}

	// Errors can contain the admin URL, a password-bearing DDL statement or
	// a server-supplied detail. Only report known operation labels and SQLSTATE.
	state := regexp.MustCompile(`\bSQLSTATE[ :]+([A-Z0-9]{5})\b`)
	check := func(operation string, err error) {
		t.Helper()
		if err == nil {
			return
		}
		code := "unavailable"
		if match := state.FindStringSubmatch(err.Error()); match != nil {
			code = match[1]
		}
		t.Fatalf("%s: SQLSTATE %s", operation, code)
	}
	adminURL, err := url.Parse(admin)
	check("parse admin URL", err)
	superuser, err := pgx.Connect(ctx, admin)
	check("connect admin", err)
	// Cleanups run last-in-first-out after the test context has been canceled.
	cleanup := func(operation string, action func(context.Context) error) {
		t.Cleanup(func() {
			cleanupCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			check(operation, action(cleanupCtx))
		})
	}
	cleanup("close admin", superuser.Close)
	drop := func(kind, name string) {
		cleanup("drop "+kind, func(ctx context.Context) error {
			_, err := superuser.Exec(ctx, "DROP "+kind+" "+name)
			return err
		})
	}
	for _, runtime := range []string{"cdnca_control_app", "cdnca_plugin_webhook_runtime", "cdnca_control_runtime"} {
		_, err := superuser.Exec(ctx, "CREATE ROLE "+runtime+" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS")
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42710" { // Pre-existing installer role.
			continue
		}
		check("create runtime role", err)
		drop("ROLE", runtime)
	}
	role := fmt.Sprintf("native_mig_%d_%d", os.Getpid(), time.Now().UnixNano()%1_000_000)
	database, password := role, rand.Text()+"/@x"
	_, err = superuser.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, password))
	check("create login", err)
	drop("ROLE", role)
	_, err = superuser.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER %s", database, role))
	check("create database", err)
	drop("DATABASE", database)
	ownerAdmin := *adminURL
	ownerAdmin.Path = "/" + database
	installer, err := pgx.Connect(ctx, ownerAdmin.String())
	check("connect installer", err)
	_, err = installer.Exec(ctx, fmt.Sprintf("ALTER SCHEMA public OWNER TO %s; REVOKE ALL ON SCHEMA public FROM PUBLIC", role))
	closeErr := installer.Close(ctx)
	check("configure public schema", err)
	check("close installer", closeErr)

	controlURL := *adminURL
	controlURL.User, controlURL.Path = url.UserPassword(role, password), "/"+database
	dsn := controlURL.String()
	migrate := func(direction string) {
		t.Helper()
		command := exec.CommandContext(ctx, binary, "migrate", direction)
		command.Env = []string{"PATH=/usr/bin:/bin", "DATABASE_URL=" + dsn}
		if output, err := command.CombinedOutput(); err != nil {
			check("migrate "+direction, errors.New(string(output)))
		}
	}
	migrate("up")
	headOutput, err := tools.Query(ctx, dsn, "SELECT max(version) FROM schema_migrations")
	check("read migration head", err)
	var head int
	_, err = fmt.Sscan(headOutput, &head)
	check("parse migration head", err)
	_, err = tools.Query(ctx, dsn, "CREATE TABLE native_probe(value text); INSERT INTO native_probe VALUES ('before')")
	check("seed probe", err)
	parsed, err := parseNativeDSN(dsn)
	check("parse control URL", err)
	normalize := regexp.MustCompile(`[()\s]+`)
	schema := func() string {
		t.Helper()
		command := exec.CommandContext(ctx, tools.tool("pg_dump"), "-w", "--schema-only")
		command.Env = tools.environment(parsed)
		output, err := command.Output()
		check("dump schema", err)
		var lines []string
		for _, line := range strings.Split(string(output), "\n") {
			if !strings.HasPrefix(line, `\restrict`) && !strings.HasPrefix(line, `\unrestrict`) {
				lines = append(lines, normalize.ReplaceAllString(line, " "))
			}
		}
		return strings.Join(lines, "\n")
	}
	data := func() string {
		t.Helper()
		output, err := tools.Query(ctx, dsn, `SELECT (SELECT string_agg(value, ',' ORDER BY value) FROM native_probe) || '|' ||
			(SELECT md5(string_agg(version || migration_id || checksum_sha256, ',' ORDER BY version)) FROM schema_migrations)`)
		check("read probe and ledger", err)
		return output
	}

	executor := &nativeExecutor{owner: uint32(os.Getuid()), commands: nativeUnitCommands("ActiveState=inactive\nMainPID=0\n"),
		config:   NativeStandaloneConfig{ControlUnit: "cdnca-control-api.service", StepTimeout: 5 * time.Minute, DatabaseTimeout: 15 * time.Minute},
		database: tools, controlDSN: func(context.Context) (string, error) { return dsn, nil }, freeSpace: nativeFreeSpace,
		backupDir: filepath.Join(work, nativeBackupDirectory)}
	for _, depth := range []int{2, 3} {
		for range depth {
			migrate("down")
		}
		base := head - depth
		var applied []string
		for version := base + 1; version <= head; version++ {
			matches, _ := filepath.Glob(filepath.Join("..", "..", "migrations", fmt.Sprintf("%03d_*.up.sql", version)))
			if len(matches) != 1 {
				t.Fatalf("expected one migration for version %d", version)
			}
			applied = append(applied, strings.TrimSuffix(filepath.Base(matches[0]), ".up.sql"))
		}
		beforeSchema, beforeData := schema(), data()
		plan := Plan{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", depth)}
		record := &MigrationRecord{Applied: applied}
		check("verify PG tools", tools.Compatible(ctx, dsn))
		check("verify ownership", executor.expectOwnership(ctx, dsn))
		check("verify baseline", executor.expectLedger(ctx, dsn, base))
		check("prepare backup directory", executor.ensureBackupDirectory())
		check("check backup space", executor.checkBackupSpace(ctx, dsn))
		check("back up database", executor.BackupDatabase(ctx, plan, record))
		t.Logf("backup at %d: %d bytes in %dms", base, record.BackupBytes, record.BackupMillis)
		started := time.Now()
		check("apply migrations", tools.Migrate(ctx, dsn, binary))
		check("verify migrated ledger", executor.expectLedger(ctx, dsn, head))
		t.Logf("migrate %d -> %d %v in %s", base, head, applied, time.Since(started))
		_, err := tools.Query(ctx, dsn, "INSERT INTO native_probe VALUES ('written-by-candidate')")
		check("write candidate probe", err)
		if schema() == beforeSchema {
			t.Fatal("migrations did not change the schema")
		}
		assertRestored := func(label string) {
			t.Helper()
			check(label+" restore", executor.RestoreDatabase(ctx, plan, record))
			if schema() != beforeSchema || data() != beforeData {
				t.Fatalf("%s: restored schema, ledger or probe differs", label)
			}
			t.Logf("%s restore to %d in %dms", label, base, record.RestoreMillis)
		}
		assertRestored("after migration")
		// A crash between the wipe and the replay is recovered by restoring again.
		_, err = tools.run(ctx, tools.environment(parsed), parsed.password, []byte(nativeWipeSQL), tools.tool("psql"),
			"-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-f", "-")
		check("simulate interrupted restore", err)
		if err := executor.expectLedger(ctx, dsn, base); err == nil {
			t.Fatal("wipe left the ledger in place")
		}
		assertRestored("after interrupted restore")
		check("reapply migrations", tools.Migrate(ctx, dsn, binary))
		check("verify reapplied ledger", executor.expectLedger(ctx, dsn, head))
		t.Logf("remigrated %d -> %d", base, head)
	}
}
