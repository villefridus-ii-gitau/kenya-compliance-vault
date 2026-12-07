// Package sql implements store.Store over relational SQL databases including
// PostgreSQL, MySQL/MariaDB, SQLite, SQL Server, and Oracle.
//
// It supports both:
//   - Shared application database mode via NewFromStdDB(hostDB, opts) using a
//     configurable TablePrefix (default "kcv_") or SchemaName so compliance tables
//     coexist cleanly alongside host app tables without altering or closing hostDB.
//   - Separate dedicated compliance database mode via Open(dialect, dsn, opts).
package sql

import (
	"context"
	"crypto/sha256"
	stdsql "database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/store"
	"github.com/villefridus-ii-gitau/kenya-compliance-vault/values"
)

// Dialect selects SQL quoting, placeholder, and DDL conventions.
type Dialect string

const (
	DialectPostgres  Dialect = "postgres"
	DialectMySQL     Dialect = "mysql"
	DialectSQLite    Dialect = "sqlite"
	DialectSQLServer Dialect = "sqlserver"
	DialectOracle    Dialect = "oracle"
)

// dialectAliases maps common alternative names and frequent misspellings of
// database providers to the canonical dialect. It lets a config file say
// "PostgreSQL" or "sqllite" without silently falling back to a different DB.
var dialectAliases = map[string]string{
	"postgresql":   string(DialectPostgres),
	"pg":           string(DialectPostgres),
	"psql":         string(DialectPostgres),
	"postgress":    string(DialectPostgres),
	"post_gres":    string(DialectPostgres),
	"postres":      string(DialectPostgres),
	"postgresq":    string(DialectPostgres),
	"maria":        string(DialectMySQL),
	"mariadb":      string(DialectMySQL),
	"my_sql":       string(DialectMySQL),
	"sqlite3":      string(DialectSQLite),
	"sqllite":      string(DialectSQLite),
	"sql_lite":     string(DialectSQLite),
	"mssql":        string(DialectSQLServer),
	"ms_sql":       string(DialectSQLServer),
	"sql_server":   string(DialectSQLServer),
	"sqlserverdb":  string(DialectSQLServer),
	"ora":          string(DialectOracle),
	"oracledb":     string(DialectOracle),
	"oracle_db":    string(DialectOracle),
	"maria_db":     string(DialectMySQL),
	"postgre_sql":  string(DialectPostgres),
	"postgres_sql": string(DialectPostgres),
	"postgressql":  string(DialectPostgres),
	"pgsql":        string(DialectPostgres),
	"postgres_db":  string(DialectPostgres),
	"mysql_db":     string(DialectMySQL),
	"sqlite_db":    string(DialectSQLite),
}

// SupportedDialects lists the canonical dialect names accepted by this package.
func SupportedDialects() []Dialect {
	return []Dialect{DialectPostgres, DialectMySQL, DialectSQLite, DialectSQLServer, DialectOracle}
}

// NormalizeDialect resolves a user-supplied database provider name (including
// common aliases and misspellings) to a canonical Dialect. Unknown values are
// rejected with an error that lists the supported providers and suggests the
// closest one, instead of silently choosing a different backend.
func NormalizeDialect(name string) (Dialect, error) {
	allowed := make([]string, 0, len(dialectAliases)+5)
	for _, d := range SupportedDialects() {
		allowed = append(allowed, string(d))
	}
	// Include aliases as candidates so a typo of an alias ("mariadbh") suggests
	// the alias that resolves correctly.
	for alias := range dialectAliases {
		allowed = append(allowed, alias)
	}
	sort.Strings(allowed)
	resolved, err := values.OneOfAliases("SQL dialect", name, dialectAliases, allowed...)
	if err != nil {
		// Report only canonical dialects in the error; aliases are accepted but
		// are not the documented choices.
		if inv, ok := err.(*values.InvalidError); ok {
			inv.Allowed = make([]string, 0, len(SupportedDialects()))
			for _, d := range SupportedDialects() {
				inv.Allowed = append(inv.Allowed, string(d))
			}
			// Prefer a canonical dialect in the suggestion over an alias
			// ("myssql" guess: "mysql", not the equally-distant "mssql").
			if inv.Suggestion != "" {
				if canon := values.Closest(name, inv.Allowed); canon != "" {
					inv.Suggestion = canon
				}
			}
		}
		return "", err
	}
	return Dialect(resolved), nil
}

// InferDialectFromDSN guesses the dialect from a DSN's URL scheme
// (postgres://, mysql://, sqlite flows). A scheme-less DSN is a SQLite file
// path or ":memory:". An unrecognized scheme is an error rather than a guess.
func InferDialectFromDSN(dsn string) (Dialect, error) {
	trimmed := strings.TrimSpace(dsn)
	i := strings.Index(trimmed, "://")
	if i < 0 {
		return DialectSQLite, nil
	}
	switch strings.ToLower(trimmed[:i]) {
	case "postgres", "postgresql", "pgsql":
		return DialectPostgres, nil
	case "mysql", "mariadb":
		return DialectMySQL, nil
	case "sqlite", "sqlite3", "file":
		return DialectSQLite, nil
	default:
		return "", fmt.Errorf("cannot infer SQL dialect from DSN scheme %q in %q (set the dialect explicitly: postgres, mysql, sqlite)", trimmed[:i], dsn)
	}
}

// Options configures SQL store dialect, table prefix, and optional schema isolation.
type Options struct {
	Dialect     Dialect
	TablePrefix string // Defaults to "kcv_" to avoid collisions in shared app DBs
	SchemaName  string // Optional SQL schema (e.g. "compliance" on PostgreSQL)
}

// Store implements store.Store over a standard *database/sql.DB.
// dbRunner is implemented by both *sql.DB and *sql.Tx, allowing a Store clone
// to run inside a transaction for transactional outbox writes.
type dbRunner interface {
	ExecContext(context.Context, string, ...any) (stdsql.Result, error)
	QueryContext(context.Context, string, ...any) (*stdsql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *stdsql.Row
}

// safeCtx substitutes a background context for a nil one: database/sql
// panics on a nil context instead of returning an error.
func safeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// ctxGuardRunner makes a nil context from any exported Store method safe
// even though the underlying *sql.DB/*sql.Tx would panic on it.
type ctxGuardRunner struct{ dbRunner }

func (g ctxGuardRunner) ExecContext(ctx context.Context, q string, args ...any) (stdsql.Result, error) {
	return g.dbRunner.ExecContext(safeCtx(ctx), q, args...)
}
func (g ctxGuardRunner) QueryContext(ctx context.Context, q string, args ...any) (*stdsql.Rows, error) {
	return g.dbRunner.QueryContext(safeCtx(ctx), q, args...)
}
func (g ctxGuardRunner) QueryRowContext(ctx context.Context, q string, args ...any) *stdsql.Row {
	return g.dbRunner.QueryRowContext(safeCtx(ctx), q, args...)
}

// ready reports whether this Store is usable, so a nil or zero-value Store
// fails with ErrNotConfigured instead of a nil-interface panic.
func (s *Store) ready() error {
	if s == nil || s.db == nil {
		return store.ErrNotConfigured
	}
	return nil
}

type Store struct {
	db     dbRunner
	rawDB  *stdsql.DB
	opts   Options
	ownsDB bool
}

var safeIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func normalizeOptions(opts Options) (Options, error) {
	if opts.Dialect == "" {
		return opts, fmt.Errorf("SQL dialect is required (supported: postgres, mysql, sqlite, sqlserver, oracle)")
	} else {
		normalized, err := NormalizeDialect(string(opts.Dialect))
		if err != nil {
			return opts, err
		}
		opts.Dialect = normalized
	}
	if opts.TablePrefix == "" {
		opts.TablePrefix = "kcv_"
	}
	// Cap the prefix so prefix+base always fits PostgreSQL's 63-byte
	// identifier limit (which truncates silently, colliding long prefixes).
	if len(opts.TablePrefix) > 40 {
		return opts, fmt.Errorf("invalid table prefix %q: at most 40 characters", opts.TablePrefix)
	}
	if !safeIdent.MatchString(opts.TablePrefix) {
		return opts, fmt.Errorf("invalid table prefix %q", opts.TablePrefix)
	}
	if opts.SchemaName != "" && !safeIdent.MatchString(opts.SchemaName) {
		return opts, fmt.Errorf("invalid schema name %q", opts.SchemaName)
	}
	if opts.SchemaName != "" && opts.Dialect == DialectSQLite {
		return opts, fmt.Errorf("schema_name is not supported for sqlite (tables are created in the main schema)")
	}
	return opts, nil
}

// NewFromStdDB wraps an existing host application *sql.DB (shared DB mode).
// Calling Close() on the resulting Store does not close the caller's *sql.DB.
func NewFromStdDB(db *stdsql.DB, opts Options) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("nil *sql.DB")
	}
	cleanOpts, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}
	return &Store{db: ctxGuardRunner{db}, rawDB: db, opts: cleanOpts, ownsDB: false}, nil
}

// Open opens a dedicated compliance database connection and pings it.
// Ensure the appropriate driver is registered (e.g. blank-import store/sql/drivers).
func Open(dialect Dialect, dsn string, opts Options) (*Store, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return OpenContext(ctx, dialect, dsn, opts)
}

// OpenContext opens and pings a dedicated compliance database using ctx.
func OpenContext(ctx context.Context, dialect Dialect, dsn string, opts Options) (*Store, error) {
	ctx = safeCtx(ctx)
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, fmt.Errorf("dsn is required for a dedicated SQL store (use \":memory:\" for an ephemeral SQLite database)")
	}
	// A dialect passed positionally used to silently overwrite
	// Options.Dialect; a conflict between the two is almost certainly a
	// caller mistake and must be loud, not a silent backend switch.
	if dialect != "" && opts.Dialect != "" {
		pos, errPos := NormalizeDialect(string(dialect))
		opt, errOpt := NormalizeDialect(string(opts.Dialect))
		if errPos != nil {
			return nil, errPos
		}
		if errOpt != nil {
			return nil, errOpt
		}
		if pos != opt {
			return nil, fmt.Errorf("conflicting SQL dialects: argument %q vs Options.Dialect %q", pos, opt)
		}
	}
	if dialect == "" {
		dialect = opts.Dialect
	}
	if dialect == "" {
		// Infer from the DSN scheme so a postgres:// DSN without an explicit
		// dialect cannot silently land in an SQLite file named after the URL.
		inferred, ierr := InferDialectFromDSN(dsn)
		if ierr != nil {
			return nil, ierr
		}
		dialect = inferred
	}
	opts.Dialect = dialect
	cleanOpts, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}
	var driver string
	// Use the normalized dialect so aliases and misspellings select the real
	// driver instead of failing type switches further down the line.
	switch cleanOpts.Dialect {
	case DialectPostgres:
		driver = "postgres"
	case DialectMySQL:
		driver = "mysql"
	case DialectSQLite:
		driver = "sqlite"
	default:
		return nil, fmt.Errorf("direct Open not built-in for %q; pass *sql.DB to NewFromStdDB", cleanOpts.Dialect)
	}
	db, err := stdsql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("opening %s db: %w", cleanOpts.Dialect, err)
	}
	if cleanOpts.Dialect == DialectSQLite {
		// An in-memory database belongs to one connection. For files, also
		// serialize access from this handle to avoid competing SQLite writers.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connecting to %s db: %w", cleanOpts.Dialect, err)
	}
	return &Store{db: ctxGuardRunner{db}, rawDB: db, opts: cleanOpts, ownsDB: true}, nil
}

// DB exposes the underlying *sql.DB (useful when running inspection queries).
// It is nil for a transactional Store clone.
func (s *Store) DB() *stdsql.DB {
	if s == nil {
		return nil
	}
	return s.rawDB
}

// InTx runs fn against a clone of this Store bound to one database transaction.
// The commit is aborted on error or panic. Nested transactions are rejected.
func (s *Store) InTx(ctx context.Context, fn func(store.Store) error) error {
	ctx = safeCtx(ctx)
	if s == nil || s.rawDB == nil {
		return errors.New("cannot start a transaction from a transactional store")
	}
	if fn == nil {
		return fmt.Errorf("transaction function is required")
	}
	tx, err := s.rawDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback()
	clone := *s
	clone.db = ctxGuardRunner{tx}
	clone.rawDB = nil
	clone.ownsDB = false
	// A panicking callback (including user mutate hooks) aborts the
	// transaction via the deferred rollback and surfaces as an error
	// instead of crashing the caller.
	if err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("transaction callback panicked: %v", r)
			}
		}()
		return fn(&clone)
	}(); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DriverInfo() string {
	if s == nil {
		return "sql:unconfigured"
	}
	return fmt.Sprintf("sql:%s(prefix=%s,shared=%v)", s.opts.Dialect, s.opts.TablePrefix, !s.ownsDB)
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	if s.ownsDB && s.rawDB != nil {
		return s.rawDB.Close()
	}
	return nil
}

func (s *Store) quoteIdent(id string) string {
	switch s.opts.Dialect {
	case DialectMySQL:
		return "`" + id + "`"
	case DialectSQLServer:
		return "[" + id + "]"
	default:
		return `"` + id + `"`
	}
}

func (s *Store) table(base string) string {
	name := s.opts.TablePrefix + base
	if s.opts.SchemaName != "" && s.opts.Dialect != DialectSQLite {
		return s.quoteIdent(s.opts.SchemaName) + "." + s.quoteIdent(name)
	}
	return s.quoteIdent(name)
}

func (s *Store) ph(idx int) string {
	switch s.opts.Dialect {
	case DialectPostgres:
		return fmt.Sprintf("$%d", idx)
	case DialectSQLServer:
		return fmt.Sprintf("@p%d", idx)
	case DialectOracle:
		return fmt.Sprintf(":%d", idx)
	default:
		return "?"
	}
}

func (s *Store) eq(col string, idx int) string {
	param := s.ph(idx)
	if s.opts.Dialect == DialectMySQL {
		// Legacy MySQL schemas may have case-insensitive, space-padding collations.
		param = "CAST(" + param + " AS BINARY)"
	}
	return col + " = " + param
}

func (s *Store) textType(maxLen int) string {
	if s.opts.Dialect == DialectMySQL {
		return fmt.Sprintf("VARCHAR(%d)", maxLen)
	}
	return "TEXT"
}

func (s *Store) bodyType() string {
	if s.opts.Dialect == DialectMySQL {
		return "LONGTEXT"
	}
	return "TEXT"
}

// Migrate creates all prefixed compliance vault tables if they do not exist.
func (s *Store) Migrate(ctx context.Context) error {
	if err := s.ready(); err != nil {
		return err
	}
	switch s.opts.Dialect {
	case DialectSQLServer, DialectOracle:
		return fmt.Errorf("automatic migration is unavailable for %s", s.opts.Dialect)
	}
	if s.opts.SchemaName != "" && s.opts.Dialect == DialectPostgres {
		if _, err := s.db.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS "+s.quoteIdent(s.opts.SchemaName)); err != nil {
			return fmt.Errorf("creating schema %q: %w", s.opts.SchemaName, err)
		}
	}

	idCol := s.textType(128) + " PRIMARY KEY"
	strCol := s.textType(128)
	bodyCol := s.bodyType()
	auditTenantType := strCol
	if s.opts.Dialect == DialectMySQL {
		// Preserve exact tenant bytes in the unique audit sequence index, even
		// when the database's default collation folds case or trailing spaces.
		auditTenantType = "VARBINARY(512)"
	}

	ddls := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, owner_id %s, category %s, payload %s NOT NULL)`,
			s.table("documents"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, external_id %s, status %s, payload %s NOT NULL)`,
			s.table("envelopes"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, subject_id %s, purpose %s, status %s, payload %s NOT NULL)`,
			s.table("consents"), idCol, strCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, subject_id %s, status %s, payload %s NOT NULL)`,
			s.table("dsar_requests"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, status %s, payload %s NOT NULL)`,
			s.table("breaches"), idCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, payload %s NOT NULL)`,
			s.table("transfers"), idCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, category %s, payload %s NOT NULL)`,
			s.table("retention_policies"), idCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, entity_id %s, status %s, payload %s NOT NULL)`,
			s.table("licenses"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, seq BIGINT NOT NULL, tenant_id %s, payload %s NOT NULL)`,
			s.table("audit_log"), idCol, auditTenantType, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, kind %s, idempotency_key %s, payload %s NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL DEFAULT 8, status %s NOT NULL, next_attempt_at %s NOT NULL, locked_until %s, last_error %s, created_at %s NOT NULL)`,
			s.table("outbox"), idCol, auditTenantType, strCol, auditTenantType, bodyCol, strCol, strCol, strCol, strCol, strCol),
	}

	for _, ddl := range ddls {
		if _, err := s.db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("migrating compliance table: %w (ddl=%s)", err, ddl)
		}
	}
	if err := s.migrateBinaryIdentifier(ctx, "audit_log", "tenant_id"); err != nil {
		return err
	}
	if err := s.createIndex(ctx, "audit_log", "audit_tenant_seq", "tenant_id, seq", true); err != nil {
		return err
	}
	for _, col := range []string{"tenant_id", "idempotency_key"} {
		if err := s.migrateBinaryIdentifier(ctx, "outbox", col); err != nil {
			return err
		}
	}
	if err := s.normalizeOutboxTimes(ctx); err != nil {
		return err
	}
	if err := s.createIndex(ctx, "outbox", "outbox_idem", "tenant_id, idempotency_key", true); err != nil {
		return err
	}
	if err := s.createIndex(ctx, "outbox", "outbox_claim", "status, next_attempt_at", false); err != nil {
		return err
	}
	if err := s.createIndex(ctx, "outbox", "outbox_lease", "status, locked_until", false); err != nil {
		return err
	}
	for _, table := range []string{"documents", "envelopes", "consents", "dsar_requests", "breaches", "transfers", "retention_policies", "licenses"} {
		if err := s.createIndex(ctx, table, table+"_tenant", "tenant_id, id", false); err != nil {
			return err
		}
	}
	for _, index := range []struct{ table, name, columns string }{
		{"documents", "documents_owner", "tenant_id, owner_id, id"},
		{"consents", "consent_subject_purpose", "tenant_id, subject_id, purpose, status"},
		{"dsar_requests", "dsar_subject", "tenant_id, subject_id, id"},
		{"envelopes", "envelopes_external", "external_id, id"},
	} {
		if err := s.createIndex(ctx, index.table, index.name, index.columns, false); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateBinaryIdentifier(ctx context.Context, table, column string) error {
	if s.opts.Dialect != DialectMySQL {
		return nil
	}
	const lookup = "SELECT data_type, character_maximum_length FROM information_schema.columns WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE()) AND table_name = ? AND column_name = ?"
	var kind string
	var length int
	err := s.db.QueryRowContext(ctx, lookup, s.opts.SchemaName, s.opts.TablePrefix+table, column).Scan(&kind, &length)
	if err != nil {
		return fmt.Errorf("inspecting %s.%s: %w", table, column, err)
	}
	if kind == "varbinary" && length >= 512 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, "ALTER TABLE "+s.table(table)+" MODIFY COLUMN "+s.quoteIdent(column)+" VARBINARY(512)"); err != nil {
		return fmt.Errorf("migrating %s.%s: %w", table, column, err)
	}
	return nil
}

func (s *Store) createIndex(ctx context.Context, table, name, columns string, unique bool) error {
	tbl := s.opts.TablePrefix + table
	idx := s.opts.TablePrefix + name
	// PostgreSQL truncates identifiers beyond 63 bytes. Keep generated index
	// names distinct when a shared database uses a long table prefix.
	if len(idx) > 63 {
		sum := sha256.Sum256([]byte(idx))
		idx = fmt.Sprintf("%s_%x", idx[:46], sum[:8])
	}
	ddl := "CREATE "
	if unique {
		ddl += "UNIQUE "
	}
	ddl += "INDEX "
	target := s.quoteIdent(idx) + " ON " + s.table(table) + " (" + columns + ")"
	switch s.opts.Dialect {
	case DialectPostgres, DialectSQLite:
		if _, err := s.db.ExecContext(ctx, ddl+"IF NOT EXISTS "+target); err != nil {
			return fmt.Errorf("creating index %q: %w", idx, err)
		}
	case DialectMySQL:
		// MySQL and MariaDB differ on IF NOT EXISTS for indexes.
		lookup := "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE()) AND table_name = ? AND index_name = ?"
		if unique {
			lookup += " AND non_unique = 0"
		}
		var found int
		if err := s.db.QueryRowContext(ctx, lookup, s.opts.SchemaName, tbl, idx).Scan(&found); err != nil {
			return fmt.Errorf("inspecting index %q: %w", idx, err)
		}
		if found > 0 {
			return nil
		}
		if _, err := s.db.ExecContext(ctx, ddl+target); err != nil {
			// Another instance may have completed the same migration.
			if check := s.db.QueryRowContext(ctx, lookup, s.opts.SchemaName, tbl, idx).Scan(&found); check != nil || found == 0 {
				return fmt.Errorf("creating index %q: %w", idx, err)
			}
		}
	}
	return nil
}

// DiscoverTables lists tables visible in the connected database (used to verify
// shared DB coexistence or dedicated compliance DB isolation).
func (s *Store) DiscoverTables(ctx context.Context) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	var query string
	var args []any
	switch s.opts.Dialect {
	case DialectSQLite:
		query = "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
	default:
		query = "SELECT table_name FROM information_schema.tables"
		if s.opts.SchemaName != "" {
			query += " WHERE table_schema = " + s.ph(1)
			args = append(args, s.opts.SchemaName)
		}
		query += " ORDER BY table_name"
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func (s *Store) upsert(ctx context.Context, tableName string, cols []string, vals []any) error {
	quotedCols := make([]string, len(cols))
	placeholders := make([]string, len(cols))
	updates := make([]string, 0, len(cols)-1)
	for i, c := range cols {
		qc := s.quoteIdent(c)
		quotedCols[i] = qc
		placeholders[i] = s.ph(i + 1)
		if c != "id" {
			switch s.opts.Dialect {
			case DialectMySQL:
				updates = append(updates, fmt.Sprintf("%s = VALUES(%s)", qc, qc))
			default:
				updates = append(updates, fmt.Sprintf("%s = EXCLUDED.%s", qc, qc))
			}
		}
	}

	switch s.opts.Dialect {
	case DialectPostgres, DialectSQLite:
		q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (id) DO UPDATE SET %s",
			s.table(tableName), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "), strings.Join(updates, ", "))
		_, err := s.db.ExecContext(ctx, q, vals...)
		return err
	case DialectMySQL:
		q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON DUPLICATE KEY UPDATE %s",
			s.table(tableName), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "), strings.Join(updates, ", "))
		_, err := s.db.ExecContext(ctx, q, vals...)
		return err
	default:
		// Portable fallback: UPDATE then INSERT
		setClauses := make([]string, 0, len(cols)-1)
		updArgs := make([]any, 0, len(vals))
		idx := 1
		for i, c := range cols {
			if c == "id" {
				continue
			}
			setClauses = append(setClauses, fmt.Sprintf("%s = %s", s.quoteIdent(c), s.ph(idx)))
			updArgs = append(updArgs, vals[i])
			idx++
		}
		updArgs = append(updArgs, vals[0])
		updQ := fmt.Sprintf("UPDATE %s SET %s WHERE id = %s", s.table(tableName), strings.Join(setClauses, ", "), s.ph(idx))
		res, err := s.db.ExecContext(ctx, updQ, updArgs...)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				return nil
			}
		}
		insQ := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", s.table(tableName), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "))
		_, err = s.db.ExecContext(ctx, insQ, vals...)
		return err
	}
}

func getByID[T any](ctx context.Context, s *Store, tableName, tenantID, id string) (*T, error) {
	q := "SELECT payload FROM " + s.table(tableName) + " WHERE " + s.eq("id", 1) + " AND " + s.eq("tenant_id", 2)
	var raw string
	err := s.db.QueryRowContext(ctx, q, id, tenantID).Scan(&raw)
	if errors.Is(err, stdsql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) tenantFilter(f store.Filter) ([]string, []any) {
	if f.ExactTenant || f.TenantID != "" {
		return []string{s.eq("tenant_id", 1)}, []any{f.TenantID}
	}
	return nil, nil
}

func listByWhere[T any](ctx context.Context, s *Store, tableName string, conds []string, args []any, orderBy string, f store.Filter) ([]*T, error) {
	out := []*T{}
	err := walkByWhere(ctx, s, tableName, conds, args, orderBy, f, func(item *T) error {
		out = append(out, item)
		return nil
	})
	return out, err
}

func walkByWhere[T any](ctx context.Context, s *Store, tableName string, conds []string, args []any, orderBy string, f store.Filter, visit func(*T) error) error {
	q := "SELECT payload FROM " + s.table(tableName)
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	if orderBy != "" {
		q += " ORDER BY " + orderBy
	}
	q += s.page(f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var item T
		if err := json.Unmarshal(raw, &item); err != nil {
			return err
		}
		if err := visit(&item); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) page(limit, offset int) string {
	clause := ""
	switch {
	case s.opts.Dialect == DialectSQLServer || s.opts.Dialect == DialectOracle:
		if limit > 0 || offset > 0 {
			clause = fmt.Sprintf(" OFFSET %d ROWS", max(offset, 0))
			if limit > 0 {
				clause += fmt.Sprintf(" FETCH NEXT %d ROWS ONLY", limit)
			}
		}
		return clause
	case limit > 0:
		clause = fmt.Sprintf(" LIMIT %d", limit)
	case offset > 0 && s.opts.Dialect == DialectSQLite:
		clause = " LIMIT -1"
	case offset > 0 && s.opts.Dialect == DialectMySQL:
		clause = " LIMIT 18446744073709551615"
	}
	if offset > 0 {
		clause += fmt.Sprintf(" OFFSET %d", offset)
	}
	return clause
}

func (s *Store) SaveDocument(ctx context.Context, doc *store.Document) error {
	if doc == nil {
		return fmt.Errorf("document is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "documents", []string{"id", "tenant_id", "owner_id", "category", "payload"},
		[]any{doc.ID, doc.TenantID, doc.OwnerID, doc.Category, string(b)})
}
func (s *Store) GetDocument(ctx context.Context, tenantID, id string) (*store.Document, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	return getByID[store.Document](ctx, s, "documents", tenantID, id)
}

func (s *Store) UpdateDocument(ctx context.Context, doc *store.Document) error {
	if doc == nil {
		return fmt.Errorf("document is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	return s.replaceVersioned(ctx, "documents", doc.ID, doc.TenantID, doc.Revision, doc, "")
}

func (s *Store) ListDocuments(ctx context.Context, f store.Filter) ([]*store.Document, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	addCond := func(col, val string) {
		if val != "" {
			args = append(args, val)
			conds = append(conds, s.eq(col, len(args)))
		}
	}
	addCond("category", f.Category)
	addCond("owner_id", f.SubjectID)
	return listByWhere[store.Document](ctx, s, "documents", conds, args, "id ASC", f)
}

func (s *Store) SaveEnvelope(ctx context.Context, env *store.Envelope) error {
	if env == nil {
		return fmt.Errorf("envelope is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "envelopes", []string{"id", "tenant_id", "external_id", "status", "payload"},
		[]any{env.ID, env.TenantID, env.ExternalID, string(env.Status), string(b)})
}
func (s *Store) GetEnvelope(ctx context.Context, tenantID, id string) (*store.Envelope, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	return getByID[store.Envelope](ctx, s, "envelopes", tenantID, id)
}

// UpdateEnvelope conditionally replaces a record without changing the schema.
// The payload comparison also protects against an intervening unversioned save.
func (s *Store) UpdateEnvelope(ctx context.Context, env *store.Envelope) error {
	if env == nil {
		return fmt.Errorf("envelope is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	return s.replaceVersioned(ctx, "envelopes", env.ID, env.TenantID, env.Revision, env, env.Status)
}

func (s *Store) replaceVersioned(ctx context.Context, table, id, tenantID string, revision uint64, updated any, status store.EnvelopeStatus) error {
	where := " WHERE " + s.eq("id", 1) + " AND " + s.eq("tenant_id", 2)
	var raw []byte
	err := s.db.QueryRowContext(ctx, "SELECT payload FROM "+s.table(table)+where, id, tenantID).Scan(&raw)
	if errors.Is(err, stdsql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	var current struct{ Revision uint64 }
	if err := json.Unmarshal(raw, &current); err != nil {
		return err
	}
	if revision == 0 || current.Revision != revision-1 {
		return store.ErrConflict
	}
	payload, err := json.Marshal(updated)
	if err != nil {
		return err
	}
	query := "UPDATE " + s.table(table) + " SET payload = " + s.ph(1)
	args := []any{string(payload)}
	if status != "" {
		query += ", status = " + s.ph(2)
		args = append(args, status)
	}
	n := len(args)
	query += " WHERE " + s.eq("id", n+1) + " AND " + s.eq("tenant_id", n+2) + " AND " + s.eq("payload", n+3)
	args = append(args, id, tenantID, string(raw))
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return store.ErrConflict
	}
	return err
}
func (s *Store) GetEnvelopeByExternalID(ctx context.Context, externalID string) (*store.Envelope, error) {
	if externalID == "" {
		return nil, store.ErrNotFound
	}
	matches, err := listByWhere[store.Envelope](ctx, s, "envelopes", []string{s.eq("external_id", 1)}, []any{externalID}, "id ASC", store.Filter{Limit: 2})
	if err != nil {
		return nil, err
	}
	switch len(matches) {
	case 0:
		return nil, store.ErrNotFound
	case 1:
		return matches[0], nil
	default:
		return nil, store.ErrConflict
	}
}
func (s *Store) ListEnvelopes(ctx context.Context, f store.Filter) ([]*store.Envelope, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, s.eq("status", len(args)))
	}
	return listByWhere[store.Envelope](ctx, s, "envelopes", conds, args, "id ASC", f)
}

func (s *Store) SaveConsent(ctx context.Context, rec *store.ConsentRecord) error {
	if rec == nil {
		return fmt.Errorf("consent record is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "consents", []string{"id", "tenant_id", "subject_id", "purpose", "status", "payload"},
		[]any{rec.ID, rec.TenantID, rec.SubjectID, rec.Purpose, string(rec.Status), string(b)})
}
func (s *Store) GetConsent(ctx context.Context, tenantID, id string) (*store.ConsentRecord, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	return getByID[store.ConsentRecord](ctx, s, "consents", tenantID, id)
}
func (s *Store) ListConsents(ctx context.Context, f store.Filter) ([]*store.ConsentRecord, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	for _, pair := range [][2]string{{"subject_id", f.SubjectID}, {"purpose", f.Purpose}, {"status", f.Status}} {
		if pair[1] != "" {
			args = append(args, pair[1])
			conds = append(conds, s.eq(pair[0], len(args)))
		}
	}
	return listByWhere[store.ConsentRecord](ctx, s, "consents", conds, args, "id ASC", f)
}

func (s *Store) SaveDSAR(ctx context.Context, req *store.DSARRequest) error {
	if req == nil {
		return fmt.Errorf("dsar request is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "dsar_requests", []string{"id", "tenant_id", "subject_id", "status", "payload"},
		[]any{req.ID, req.TenantID, req.SubjectID, string(req.Status), string(b)})
}
func (s *Store) GetDSAR(ctx context.Context, tenantID, id string) (*store.DSARRequest, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	return getByID[store.DSARRequest](ctx, s, "dsar_requests", tenantID, id)
}
func (s *Store) ListDSARs(ctx context.Context, f store.Filter) ([]*store.DSARRequest, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	for _, pair := range [][2]string{{"subject_id", f.SubjectID}, {"status", f.Status}} {
		if pair[1] != "" {
			args = append(args, pair[1])
			conds = append(conds, s.eq(pair[0], len(args)))
		}
	}
	return listByWhere[store.DSARRequest](ctx, s, "dsar_requests", conds, args, "id ASC", f)
}

func (s *Store) SaveBreach(ctx context.Context, inc *store.BreachIncident) error {
	if inc == nil {
		return fmt.Errorf("breach incident is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(inc)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "breaches", []string{"id", "tenant_id", "status", "payload"},
		[]any{inc.ID, inc.TenantID, inc.Status, string(b)})
}
func (s *Store) GetBreach(ctx context.Context, tenantID, id string) (*store.BreachIncident, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	return getByID[store.BreachIncident](ctx, s, "breaches", tenantID, id)
}
func (s *Store) ListBreaches(ctx context.Context, f store.Filter) ([]*store.BreachIncident, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, s.eq("status", len(args)))
	}
	return listByWhere[store.BreachIncident](ctx, s, "breaches", conds, args, "id ASC", f)
}

func (s *Store) SaveTransfer(ctx context.Context, tr *store.CrossBorderTransfer) error {
	if tr == nil {
		return fmt.Errorf("transfer record is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(tr)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "transfers", []string{"id", "tenant_id", "payload"},
		[]any{tr.ID, tr.TenantID, string(b)})
}
func (s *Store) ListTransfers(ctx context.Context, f store.Filter) ([]*store.CrossBorderTransfer, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	return listByWhere[store.CrossBorderTransfer](ctx, s, "transfers", conds, args, "id ASC", f)
}

// existingTenantID returns the tenant owning row id in table, if any.
func (s *Store) existingTenantID(ctx context.Context, table, id string) (string, bool, error) {
	q := "SELECT tenant_id FROM " + s.table(table) + " WHERE " + s.eq("id", 1)
	var tenant string
	err := s.db.QueryRowContext(ctx, q, id).Scan(&tenant)
	if errors.Is(err, stdsql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return tenant, true, nil
}

// guardTenantOverwrite rejects replacing a record owned by another tenant:
// upserts keyed only on id would silently move policies/licences across
// tenants when a caller reuses an ID from another tenant's namespace.
func (s *Store) guardTenantOverwrite(ctx context.Context, table, id, tenantID string) error {
	owner, exists, err := s.existingTenantID(ctx, table, id)
	if err != nil {
		return err
	}
	if exists && owner != tenantID {
		return store.ErrConflict
	}
	return nil
}

func (s *Store) SaveRetentionPolicy(ctx context.Context, pol *store.RetentionPolicy) error {
	if pol == nil {
		return fmt.Errorf("retention policy is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	if err := s.guardTenantOverwrite(ctx, "retention_policies", pol.ID, pol.TenantID); err != nil {
		return err
	}
	b, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "retention_policies", []string{"id", "tenant_id", "category", "payload"},
		[]any{pol.ID, pol.TenantID, pol.Category, string(b)})
}
func (s *Store) GetRetentionPolicy(ctx context.Context, tenantID, id string) (*store.RetentionPolicy, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	return getByID[store.RetentionPolicy](ctx, s, "retention_policies", tenantID, id)
}
func (s *Store) ListRetentionPolicies(ctx context.Context, f store.Filter) ([]*store.RetentionPolicy, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	if f.Category != "" {
		args = append(args, f.Category)
		conds = append(conds, s.eq("category", len(args)))
	}
	return listByWhere[store.RetentionPolicy](ctx, s, "retention_policies", conds, args, "id ASC", f)
}

func (s *Store) SaveLicense(ctx context.Context, lic *store.ComplianceLicense) error {
	if lic == nil {
		return fmt.Errorf("compliance license is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	if err := s.guardTenantOverwrite(ctx, "licenses", lic.ID, lic.TenantID); err != nil {
		return err
	}
	b, err := json.Marshal(lic)
	if err != nil {
		return err
	}
	return s.upsert(ctx, "licenses", []string{"id", "tenant_id", "entity_id", "status", "payload"},
		[]any{lic.ID, lic.TenantID, lic.EntityID, lic.Status, string(b)})
}
func (s *Store) ListLicenses(ctx context.Context, f store.Filter) ([]*store.ComplianceLicense, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	for _, pair := range [][2]string{{"entity_id", f.EntityID}, {"status", f.Status}} {
		if pair[1] != "" {
			args = append(args, pair[1])
			conds = append(conds, s.eq(pair[0], len(args)))
		}
	}
	return listByWhere[store.ComplianceLicense](ctx, s, "licenses", conds, args, "id ASC", f)
}

func (s *Store) AppendAudit(ctx context.Context, entry *store.AuditEntry) error {
	if entry == nil {
		return fmt.Errorf("audit entry is required")
	}
	if err := s.ready(); err != nil {
		return err
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	q := fmt.Sprintf("INSERT INTO %s (id, seq, tenant_id, payload) VALUES (%s, %s, %s, %s)",
		s.table("audit_log"), s.ph(1), s.ph(2), s.ph(3), s.ph(4))
	if s.opts.Dialect == DialectPostgres || s.opts.Dialect == DialectSQLite {
		q += " ON CONFLICT (tenant_id, seq) DO NOTHING"
		result, err := s.db.ExecContext(ctx, q, entry.ID, entry.Sequence, entry.TenantID, string(b))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err == nil && count == 0 {
			return store.ErrConflict
		}
		return err
	}
	_, err = s.db.ExecContext(ctx, q, entry.ID, entry.Sequence, entry.TenantID, string(b))
	if err != nil && s.opts.Dialect == DialectMySQL {
		if head, lookup := s.GetLatestAudit(ctx, entry.TenantID); lookup == nil && head.Sequence >= entry.Sequence {
			return store.ErrConflict
		}
	}
	return err
}

func (s *Store) GetLatestAudit(ctx context.Context, tenantID string) (*store.AuditEntry, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	q := "SELECT payload FROM " + s.table("audit_log") + " WHERE " + s.eq("tenant_id", 1) + " ORDER BY seq DESC" + s.page(1, 0)
	var raw string
	err := s.db.QueryRowContext(ctx, q, tenantID).Scan(&raw)
	if errors.Is(err, stdsql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var out store.AuditEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) WalkAudit(ctx context.Context, tenantID string, visit func(*store.AuditEntry) error) error {
	if err := s.ready(); err != nil {
		return err
	}
	return walkByWhere(ctx, s, "audit_log", []string{s.eq("tenant_id", 1)}, []any{tenantID}, "seq ASC", store.Filter{}, visit)
}

func (s *Store) ListAudit(ctx context.Context, f store.Filter) ([]*store.AuditEntry, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	conds, args := s.tenantFilter(f)
	return listByWhere[store.AuditEntry](ctx, s, "audit_log", conds, args, "seq ASC", f)
}
