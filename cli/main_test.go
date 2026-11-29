package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kenya-compliance-vault")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cli failed: %v\n%s", err, out)
	}
	return bin
}

// A misspelled database provider must fail loudly: silently falling back to an
// in-memory store would make operators believe records were persisted.
func TestCLIMisspelledDialectFailsLoudly(t *testing.T) {
	bin := buildCLI(t)
	out, err := exec.Command(bin, "verify", "--db-dialect", "postgress", "--db-dsn", filepath.Join(t.TempDir(), "vault.db")).CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for misspelled dialect, got:\n%s", out)
	}
	if !strings.Contains(string(out), "postgres") {
		t.Fatalf("error should name the supported provider: %s", out)
	}
	// A misspelled route category should suggest a valid one instead of failing generically.
	routesOut, err := exec.Command(bin, "routes", "--category", "esing").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for misspelled category, got:\n%s", routesOut)
	}
	if !strings.Contains(string(routesOut), "esign") {
		t.Fatalf("error should suggest the closest category: %s", routesOut)
	}
	// Accepted aliases should keep working.
	aliasOut, err := exec.Command(bin, "routes", "--category", "E-Sign").CombinedOutput()
	if err != nil || !strings.Contains(string(aliasOut), "esign.envelopes.create") {
		t.Fatalf("route category alias failed: %v\n%s", err, aliasOut)
	}
}

// Stray arguments, blank tenants and contradictory DB flags must fail before
// any command runs, rather than being silently ignored.
func TestCLIFlagCombinationValidation(t *testing.T) {
	t.Setenv("KCV_DB_DSN", "")
	bin := buildCLI(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"stray positional arg", []string{"routes", "--category", "esign", "extra"}, "unexpected argument"},
		{"blank tenant", []string{"verify", "--tenant", "   "}, "--tenant"},
		{"memory with dsn", []string{"serve", "--db-dialect", "memory", "--db-dsn", "ignored.db", "--addr", ":0"}, "--db-dsn"},
		{"migrate memory", []string{"migrate", "--db-dialect", "memory", "--db-dsn", "ignored.db"}, "persistent --db-dialect"},
		{"empty addr", []string{"serve", "--addr", "  "}, "--addr"},
		{"explicit remote listener", []string{"serve", "--db-dialect", "memory", "--addr", ":0"}, "--allow-remote"},
		{"missing postgres DSN", []string{"serve", "--db-dialect", "postgres"}, "--db-dsn"},
		{"missing audit target", []string{"verify-audit"}, "--db-dsn"},
		{"empty envelope", []string{"verify-seal", "--envelope", "  "}, "--envelope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := exec.Command(bin, tc.args...).CombinedOutput()
			if err == nil {
				t.Fatalf("expected non-zero exit, got:\n%s", out)
			}
			if !strings.Contains(string(out), tc.want) {
				t.Fatalf("expected error containing %q, got:\n%s", tc.want, out)
			}
		})
	}
}

func TestCLIWorkflow(t *testing.T) {
	bin := buildCLI(t)

	// 1. routes subcommand
	routesCmd := exec.Command(bin, "routes", "--category", "esign")
	routesOut, err := routesCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("routes failed: %v\n%s", err, routesOut)
	}
	var listed []map[string]any
	if err := json.Unmarshal(routesOut, &listed); err != nil || len(listed) == 0 {
		t.Fatalf("expected non-empty JSON routes, got %q err=%v", string(routesOut), err)
	}

	// 2. migrate on SQLite
	dbPath := filepath.Join(t.TempDir(), "vault.db")
	blobDir := filepath.Join(t.TempDir(), "blobs")
	migOut, err := exec.Command(bin, "migrate", "--db-dialect", "sqlite", "--db-dsn", dbPath, "--table-prefix", "kcv_").CombinedOutput()
	if err != nil {
		t.Fatalf("migrate failed: %v\n%s", err, migOut)
	}
	if !strings.Contains(string(migOut), "Migrated Kenya Compliance Vault tables cleanly") {
		t.Fatalf("unexpected migrate output: %s", migOut)
	}

	// 3. verify on SQLite (runs HTTP + DB compliance suite in-process).
	// Persistent blobs now require a stable AES key from the environment.
	verifyCmd := exec.Command(bin, "verify", "--db-dialect", "sqlite", "--db-dsn", dbPath, "--blob-dir", blobDir, "--tenant", "cli-test")
	verifyCmd.Env = append(os.Environ(), "KCV_ENCRYPTION_KEY_HEX="+strings.Repeat("11", 32))
	verOut, err := verifyCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify failed: %v\n%s", err, verOut)
	}
	if !strings.Contains(string(verOut), "[PASS]") {
		t.Fatalf("expected PASS lines in verify output:\n%s", verOut)
	}

	// 4. verify-audit on populated SQLite DB
	audOut, err := exec.Command(bin, "verify-audit", "--db-dialect", "sqlite", "--db-dsn", dbPath, "--tenant", "cli-test").CombinedOutput()
	if err != nil {
		t.Fatalf("verify-audit failed: %v\n%s", err, audOut)
	}
	if !strings.Contains(string(audOut), `"valid": true`) {
		t.Fatalf("expected valid audit chain output:\n%s", audOut)
	}

	// 5. compliance-check succeeds with exit 0 after verification populated audit chain
	chkOut, err := exec.Command(bin, "compliance-check", "--db-dialect", "sqlite", "--db-dsn", dbPath, "--tenant", "cli-test").CombinedOutput()
	if err != nil {
		t.Fatalf("compliance-check failed: %v\n%s", err, chkOut)
	}
	if !strings.Contains(string(chkOut), `"compliant": true`) {
		t.Fatalf("expected compliant=true, got:\n%s", chkOut)
	}

	// 6. Unknown command exits non-zero
	bad := exec.Command(bin, "unknown-subcommand")
	bad.Env = os.Environ()
	if err := bad.Run(); err == nil {
		t.Fatalf("expected non-zero exit code for unknown command")
	}
}
