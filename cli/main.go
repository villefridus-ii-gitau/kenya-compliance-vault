// Command kenya-compliance-vault provides a CLI for migrating compliance vault schemas,
// inspecting predefined routes, running ODPC readiness checks, verifying immutable audit
// chains and KICA §83P e-signature seals, executing API/DB verification suites, and
// serving the REST API & Compliance Studio UI.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/api"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/routes"
	sqlstore "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql"
	_ "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql/drivers"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/verify"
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
		list, err := routes.ResolvePredefined(*cat)
		must(err)
		printJSON(list)

	case "migrate":
		fs := flag.NewFlagSet("migrate", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "SQL dialect (sqlite, postgres, mysql)")
		dsn := fs.String("db-dsn", "compliance.db", "Database DSN")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix (prevents collisions in shared app DBs)")
		schema := fs.String("db-schema", "", "Optional SQL schema (e.g. compliance)")
		_ = fs.Parse(os.Args[2:])
		v, err := vault.New(vault.Config{
			Dialect:     sqlstore.Dialect(*dialect),
			DSN:         *dsn,
			TablePrefix: *prefix,
			SchemaName:  *schema,
			AutoMigrate: true,
		})
		must(err)
		defer v.Close()
		fmt.Printf("Migrated Kenya Compliance Vault tables cleanly (%s)\n", v.Store.DriverInfo())

	case "compliance-check":
		fs := flag.NewFlagSet("compliance-check", flag.ExitOnError)
		dialect := fs.String("db-dialect", "sqlite", "Database dialect (sqlite, postgres, mysql, memory)")
		dsn := fs.String("db-dsn", "", "Database DSN")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		tenant := fs.String("tenant", "default", "Tenant ID")
		_ = fs.Parse(os.Args[2:])
		v := openVault(*dialect, *dsn, *prefix, "", "")
		defer v.Close()
		rep, err := v.Readiness.Check(context.Background(), *tenant)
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
		tenant := fs.String("tenant", "default", "Tenant ID")
		_ = fs.Parse(os.Args[2:])
		v := openVault(*dialect, *dsn, *prefix, "", "")
		defer v.Close()
		ver, err := v.Audit.VerifyChain(context.Background(), *tenant)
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
		blobDir := fs.String("blob-dir", ".vault-blobs", "Encrypted blob directory")
		tenant := fs.String("tenant", "default", "Tenant ID")
		envID := fs.String("envelope", "", "Envelope ID")
		_ = fs.Parse(os.Args[2:])
		if *envID == "" {
			must(fmt.Errorf("--envelope is required"))
		}
		v := openVault(*dialect, *dsn, *prefix, "", *blobDir)
		defer v.Close()
		ver, err := v.ESign.VerifySeal(context.Background(), *tenant, *envID)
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
		blobDir := fs.String("blob-dir", "", "Optional blob directory")
		baseURL := fs.String("base-url", "", "Optional running server URL (runs in-process if omitted)")
		tenant := fs.String("tenant", "cli-verify", "Tenant ID")
		asJSON := fs.Bool("json", false, "Print report as JSON")
		_ = fs.Parse(os.Args[2:])
		v := openVault(*dialect, *dsn, *prefix, "", *blobDir)
		defer v.Close()
		srv := api.NewServer(v)
		runner := verify.NewRunner(verify.Options{
			BaseURL:  *baseURL,
			Handler:  srv,
			Vault:    v,
			TenantID: *tenant,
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
		addr := fs.String("addr", ":8090", "HTTP listen address")
		dialect := fs.String("db-dialect", "sqlite", "Database dialect (sqlite, postgres, mysql, memory)")
		dsn := fs.String("db-dsn", "", "Database DSN (empty uses in-memory store)")
		prefix := fs.String("table-prefix", "kcv_", "Table prefix")
		schema := fs.String("db-schema", "", "Optional SQL schema")
		blobDir := fs.String("blob-dir", "", "Encrypted blob directory (empty uses memory)")
		_ = fs.Parse(os.Args[2:])
		v := openVault(*dialect, *dsn, *prefix, *schema, *blobDir)
		defer v.Close()
		srv := api.NewServer(v)
		fmt.Printf("kenya-compliance-vault listening on http://localhost%s (store=%s)\n", *addr, v.Store.DriverInfo())
		must(http.ListenAndServe(*addr, srv))

	default:
		printUsage()
		os.Exit(1)
	}
}

func openVault(dialect, dsn, prefix, schema, blobDir string) *vault.ComplianceVault {
	cfg := vault.Config{
		TablePrefix: prefix,
		SchemaName:  schema,
		BlobDir:     blobDir,
		AutoMigrate: true,
	}
	if dialect != "memory" && dsn != "" {
		cfg.Dialect = sqlstore.Dialect(dialect)
		cfg.DSN = dsn
	}
	v, err := vault.New(cfg)
	must(err)
	return v
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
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
  kenya-compliance-vault serve --addr :8090 [--db-dialect sqlite --db-dsn vault.db]`)
}
