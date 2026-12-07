// Command kenya-compliance-vault provides a CLI for migrating compliance vault schemas,
// inspecting predefined routes, running ODPC readiness checks, verifying immutable audit
// chains and KICA §83P e-signature seals, executing API/DB verification suites, and
// serving the REST API & Compliance Studio UI.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/api"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/routes"
	sqlstore "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql"
	_ "github.com/villefridus-ii-gitau/kenya-compliance-vault/store/sql/drivers"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/vault"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/verify"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
	case "routes":
		fs := flag.NewFlagSet("routes", flag.ExitOnError)
		cat := fs.String("category", "all", "Route category (all, vault, esign, consent, dsar, breach, transfer, retention, audit)")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		if strings.TrimSpace(*cat) == "" {
			must(fmt.Errorf("--category must not be empty (use all)"))
		}
		list, err := routes.ResolvePredefined(*cat)
		must(err)
		printJSON(list)

	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "SQL dialect (sqlite, postgres, mysql)")
		dsn := fs.String("db-dsn", "", "Database DSN (falls back to KCV_DB_DSN)")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix (prevents collisions in shared app DBs)")
		schema := fs.String("db-schema", "", "Optional SQL schema (e.g. compliance)")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		resolved, memory, err := resolveCLIDialect(*dialect)
		must(err)
		if memory {
			must(fmt.Errorf("migrate requires a persistent --db-dialect (sqlite, postgres, mysql); memory cannot be migrated"))
		}
		dbDSN := databaseDSN(*dsn)
		if dbDSN == "" && resolved == sqlstore.DialectSQLite {
			dbDSN = "compliance.db"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		db, err := sqlstore.OpenContext(ctx, resolved, dbDSN, sqlstore.Options{
			TablePrefix: *prefix,
			SchemaName:  *schema,
		})
		must(err)
		defer db.Close()
		must(db.Migrate(ctx))
		fmt.Printf("Migrated Kenya Compliance Vault tables cleanly (%s, dsn=%s)\n", db.DriverInfo(), dbDSN)

	case "compliance-check":
		fs := flag.NewFlagSet("compliance-check", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "Database dialect (sqlite, postgres, mysql, memory)")
		dsn := fs.String("db-dsn", "", "Database DSN")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		schema := fs.String("db-schema", "", "Optional SQL schema")
		tenant := fs.String("tenant", "default", "Tenant ID")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		tenantID := validateTenant(*tenant)
		must(checkCLITarget(*dialect, *dsn))
		v := openVault(*dialect, *dsn, *prefix, *schema, "", false, false)
		defer v.Close()
		rep, err := v.Readiness.Check(context.Background(), tenantID)
		must(err)
		printJSON(rep)
		if !rep.Compliant {
			os.Exit(2)
		}

	case "verify-audit":
		fs := flag.NewFlagSet("verify-audit", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "Database dialect")
		dsn := fs.String("db-dsn", "", "Database DSN")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		schema := fs.String("db-schema", "", "Optional SQL schema")
		tenant := fs.String("tenant", "default", "Tenant ID")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		tenantID := validateTenant(*tenant)
		must(checkCLITarget(*dialect, *dsn))
		v := openVault(*dialect, *dsn, *prefix, *schema, "", false, false)
		defer v.Close()
		ver, err := v.Audit.VerifyChain(context.Background(), tenantID)
		must(err)
		printJSON(ver)
		if !ver.Valid {
			os.Exit(2)
		}

	case "verify-seal":
		fs := flag.NewFlagSet("verify-seal", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "Database dialect")
		dsn := fs.String("db-dsn", "", "Database DSN")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		schema := fs.String("db-schema", "", "Optional SQL schema")
		blobDir := fs.String("blob-dir", ".vault-blobs", "Encrypted blob directory")
		tenant := fs.String("tenant", "default", "Tenant ID")
		envID := fs.String("envelope", "", "Envelope ID")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		*envID = strings.TrimSpace(*envID)
		if *envID == "" {
			must(fmt.Errorf("--envelope is required"))
		}
		tenantID := validateTenant(*tenant)
		if databaseDSN(*dsn) == "" || strings.TrimSpace(*blobDir) == "" {
			must(fmt.Errorf("verify-seal requires --db-dsn or KCV_DB_DSN and a --blob-dir"))
		}
		v := openVault(*dialect, *dsn, *prefix, *schema, *blobDir, false, true)
		defer v.Close()
		ver, err := v.ESign.VerifySeal(context.Background(), tenantID, *envID)
		must(err)
		printJSON(ver)
		if !ver.Valid {
			os.Exit(2)
		}

	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "Database dialect (sqlite, postgres, mysql, memory)")
		dsn := fs.String("db-dsn", "", "Database DSN (empty uses memory)")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		schema := fs.String("db-schema", "", "Optional SQL schema")
		blobDir := fs.String("blob-dir", "", "Optional blob directory")
		baseURL := fs.String("base-url", "", "Optional running server URL (runs in-process if omitted)")
		tenant := fs.String("tenant", "cli-verify", "Tenant ID")
		asJSON := fs.Bool("json", false, "Print report as JSON")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		tenantID := validateTenant(*tenant)
		v := openVault(*dialect, *dsn, *prefix, *schema, *blobDir, true, false)
		defer v.Close()
		srv := api.NewServer(v)
		runner := verify.NewRunner(verify.Options{
			BaseURL:  *baseURL,
			Handler:  srv,
			Vault:    v,
			TenantID: tenantID,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		rep, err := runner.RunAll(ctx)
		must(err)
		if *asJSON {
			printJSON(rep)
		} else {
			fmt.Print(rep.FormatText())
		}
		if !rep.Passed {
			os.Exit(2)
		}

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		addr := fs.String("addr", "127.0.0.1:8090", "HTTP listen address")
		allowRemote := fs.Bool("allow-remote", false, "Permit a non-loopback listener behind an authenticated gateway")
		dialect := fs.String("db-dialect", "sqlite", "Database dialect (sqlite, postgres, mysql, memory)")
		dsn := fs.String("db-dsn", "", "Database DSN (empty uses in-memory store)")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		schema := fs.String("db-schema", "", "Optional SQL schema")
		blobDir := fs.String("blob-dir", "", "Encrypted blob directory (empty uses memory)")
		autoMigrate := fs.Bool("auto-migrate", false, "Migrate database tables at startup")
		_ = fs.Parse(os.Args[2:])
		mustNoExtraArgs(fs)
		*addr = strings.TrimSpace(*addr)
		if *addr == "" {
			must(fmt.Errorf("--addr must not be empty"))
		}
		serve(*addr, *dialect, *dsn, *prefix, *schema, *blobDir, *autoMigrate, *allowRemote)

	default:
		if suggestion := closestCommand(cmd); suggestion != "" {
			fmt.Fprintf(os.Stderr, "unknown command %q — did you mean %q?\n\n", cmd, suggestion)
		} else {
			fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		}
		printUsage()
		os.Exit(1)
	}
}

// resolveCLIDialect validates the --db-dialect flag before it can be silently
// ignored. Previously a typo such as "postgress" fell through to the in-memory
// store, so operators believed their records were persisted when they were not.
func closestCommand(cmd string) string {
	return values.Closest(cmd, []string{"routes", "migrate", "compliance-check", "verify-audit", "verify-seal", "verify", "serve"})
}

func resolveCLIDialect(raw string) (dialect sqlstore.Dialect, memory bool, err error) {
	if strings.EqualFold(strings.TrimSpace(raw), "memory") {
		return "", true, nil
	}
	d, err := sqlstore.NormalizeDialect(raw)
	if err != nil {
		return "", false, fmt.Errorf("invalid --db-dialect %q: %w (supported: memory, sqlite, postgres, mysql)", raw, err)
	}
	if d == sqlstore.DialectOracle || d == sqlstore.DialectSQLServer {
		return "", false, fmt.Errorf("invalid --db-dialect %q (supported: memory, sqlite, postgres, mysql)", raw)
	}
	return d, false, nil
}

func databaseDSN(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("KCV_DB_DSN")
}

func checkCLITarget(dialect, dsn string) error {
	_, memory, err := resolveCLIDialect(dialect)
	if err != nil {
		return err
	}
	if !memory && strings.TrimSpace(databaseDSN(dsn)) == "" {
		return fmt.Errorf("--db-dsn or KCV_DB_DSN is required (use --db-dialect memory for an empty test vault)")
	}
	return nil
}

func vaultConfig(dialect, dsn, prefix, schema, blobDir string, autoMigrate bool) (vault.Config, error) {
	cfg := vault.Config{
		TablePrefix: prefix,
		SchemaName:  schema,
		BlobDir:     blobDir,
		AutoMigrate: autoMigrate,
	}
	resolved, memory, err := resolveCLIDialect(dialect)
	if err != nil {
		return cfg, err
	}
	dsn = databaseDSN(dsn)
	if memory && dsn != "" {
		return cfg, fmt.Errorf("--db-dsn or KCV_DB_DSN conflicts with --db-dialect memory")
	}
	if (resolved == sqlstore.DialectPostgres || resolved == sqlstore.DialectMySQL) && strings.TrimSpace(dsn) == "" {
		return cfg, fmt.Errorf("--db-dsn or KCV_DB_DSN is required with --db-dialect %s", resolved)
	}
	if !memory {
		cfg.Dialect = resolved
		cfg.DSN = dsn
	}
	cfg.EncryptionKey, err = readHexKey("KCV_ENCRYPTION_KEY_HEX", 32)
	if err != nil {
		return cfg, err
	}
	seed, err := readHexKey("KCV_SIGNING_SEED_HEX", ed25519.SeedSize)
	if err != nil {
		return cfg, err
	}
	if len(seed) != 0 {
		cfg.SigningPrivKey = ed25519.NewKeyFromSeed(seed)
		clear(seed)
	}
	cfg.SigningKeyID = os.Getenv("KCV_SIGNING_KEY_ID")
	return cfg, nil
}

func readHexKey(name string, size int) ([]byte, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return nil, nil
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != size {
		return nil, fmt.Errorf("%s must contain %d hexadecimal characters", name, size*2)
	}
	return decoded, nil
}

func openVault(dialect, dsn, prefix, schema, blobDir string, autoMigrate, requireSigningKey bool) *vault.ComplianceVault {
	cfg, err := vaultConfig(dialect, dsn, prefix, schema, blobDir, autoMigrate)
	must(err)
	if requireSigningKey && len(cfg.SigningPrivKey) == 0 {
		must(fmt.Errorf("KCV_SIGNING_SEED_HEX is required"))
	}
	v, err := vault.New(cfg)
	must(err)
	return v
}

func serve(addr, dialect, dsn, prefix, schema, blobDir string, autoMigrate, allowRemote bool) {
	cfg, err := vaultConfig(dialect, dsn, prefix, schema, blobDir, autoMigrate)
	must(err)
	if hasPersistentDatabase(cfg) {
		if cfg.BlobDir == "" {
			must(fmt.Errorf("--blob-dir is required with a persistent database"))
		}
		if len(cfg.SigningPrivKey) == 0 {
			must(fmt.Errorf("KCV_SIGNING_SEED_HEX is required with a persistent database"))
		}
	} else if cfg.BlobDir != "" {
		must(fmt.Errorf("a persistent database is required with --blob-dir"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	v, err := vault.NewContext(startup, cfg)
	cancel()
	must(err)
	err = serveHTTP(ctx, addr, v, allowRemote)
	must(errors.Join(err, v.Close()))
}

func hasPersistentDatabase(cfg vault.Config) bool {
	if cfg.DSN == "" {
		return false
	}
	if cfg.Dialect != sqlstore.DialectSQLite {
		return true
	}
	path, query, _ := strings.Cut(cfg.DSN, "?")
	if path == ":memory:" || path == "file::memory:" {
		return false
	}
	options, _ := url.ParseQuery(query)
	return !strings.HasPrefix(path, "file:") || !slices.Contains(options["mode"], "memory")
}

func serveHTTP(ctx context.Context, addr string, v *vault.ComplianceVault, allowRemote bool) error {
	srv := &http.Server{
		Handler:           api.NewServer(v),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if !allowRemote && !listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
		_ = listener.Close()
		return fmt.Errorf("non-loopback listeners require --allow-remote and an authenticated gateway")
	}
	fmt.Printf("kenya-compliance-vault listening on http://%s (store=%s)\n", listener.Addr(), v.Store.DriverInfo())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(drain); err != nil {
			_ = srv.Close()
			return err
		}
	}
	return nil
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

// mustNoExtraArgs rejects stray positional arguments. Without this, a typo such
// as `verify --tenant gck extra` is silently ignored and the operator may think
// the extra value was used as a filter or tenant override.
func mustNoExtraArgs(fs *flag.FlagSet) {
	if fs.NArg() > 0 {
		must(fmt.Errorf("unexpected argument(s): %s (run without arguments for usage)", strings.Join(fs.Args(), " ")))
	}
}

// validateTenant rejects blank tenant IDs, which would otherwise collapse
// every tenant's audit chain and compliance records into one shared namespace.
func validateTenant(tenant string) string {
	trimmed := strings.TrimSpace(tenant)
	if trimmed == "" {
		must(fmt.Errorf("--tenant must not be empty"))
	}
	return trimmed
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`kenya-compliance-vault — Kenya DPA 2019 / ODPC & KICA §83P E-Sign Vault CLI

Usage:
  kenya-compliance-vault routes [--category all|vault|esign|consent|dsar|breach|transfer|retention|audit]
  kenya-compliance-vault migrate --db-dialect sqlite --db-dsn app.db --table-prefix kcv_
  kenya-compliance-vault compliance-check --db-dialect sqlite --db-dsn app.db --tenant gck
  kenya-compliance-vault verify-audit --db-dialect sqlite --db-dsn app.db --tenant gck
  kenya-compliance-vault verify-seal --db-dialect sqlite --db-dsn app.db --envelope env_...
  kenya-compliance-vault verify [--db-dialect sqlite --db-dsn app.db] [--base-url http://localhost:8090]
  kenya-compliance-vault serve [--addr 127.0.0.1:8090] [--db-dsn vault.db --blob-dir ./vault-blobs]`)
}
